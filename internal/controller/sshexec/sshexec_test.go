package sshexec_test

import (
	"context"
	"crypto/ed25519"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cirruslabs/orchard/internal/controller/sshexec"
	"github.com/cirruslabs/orchard/internal/execstream"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestContextCancellationViaNetConnClose(t *testing.T) {
	clientConn, serverConn := net.Pipe()

	go func() {
		select {
		case <-t.Context().Done():
			return
		case <-time.After(5 * time.Second):
			require.NoError(t, serverConn.Close())
		}
	}()

	_, err := sshexec.New(clientConn, "doesn't", "matter", sshexec.Options{})
	require.Error(t, err)
}

func TestCommandWithOptionsNoOptionsLeaveCommandUnchanged(t *testing.T) {
	command, err := sshexec.CommandWithOptions("echo hello", sshexec.Options{})
	require.NoError(t, err)
	require.Equal(t, "echo hello", command)
}

func TestCommandWithOptionsSortsAndQuotes(t *testing.T) {
	command, err := sshexec.CommandWithOptions(
		"printf '%s|%s|%s' \"$GREETING\" \"$NAME\" \"$MULTILINE\"",
		sshexec.Options{
			Workdir: "/tmp/a'b",
			Env: map[string]string{
				"NAME":      "O'Reilly",
				"GREETING":  "hello $USER",
				"MULTILINE": "line 1\nline 2",
			},
		},
	)
	require.NoError(t, err)
	require.Equal(t, strings.Join([]string{
		"cd '/tmp/a'\\''b' || exit $?",
		"export GREETING='hello $USER'",
		"export MULTILINE='line 1",
		"line 2'",
		"export NAME='O'\\''Reilly'",
		"printf '%s|%s|%s' \"$GREETING\" \"$NAME\" \"$MULTILINE\"",
	}, "\n"), command)
}

func TestCommandWithOptionsRejectsInvalidName(t *testing.T) {
	_, err := sshexec.CommandWithOptions("echo hello", sshexec.Options{
		Env: map[string]string{
			"1INVALID": "value",
		},
	})
	require.ErrorContains(t, err, "invalid environment variable name")
}

func TestCommandWithOptionsRejectsNULValue(t *testing.T) {
	_, err := sshexec.CommandWithOptions("echo hello", sshexec.Options{
		Env: map[string]string{
			"VALID": "bad\x00value",
		},
	})
	require.ErrorContains(t, err, "contains NUL byte")
}

func TestCommandWithOptionsRejectsNULWorkdir(t *testing.T) {
	_, err := sshexec.CommandWithOptions("echo hello", sshexec.Options{
		Workdir: "bad\x00dir",
	})
	require.ErrorContains(t, err, "working directory contains NUL byte")
}

func TestRunCancelledWhileCommandWritesOutput(t *testing.T) {
	for range 20 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		clientConn, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(t, err)
		serverConn, err := listener.Accept()
		require.NoError(t, err)
		require.NoError(t, listener.Close())
		write := make(chan struct{})
		written := make(chan struct{})

		go serveOutput(t, serverConn, write, written)

		exec, err := sshexec.New(clientConn, "doesn't", "matter", sshexec.Options{})
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		frames := make(chan *execstream.Frame, 128)
		ran := make(chan error, 1)

		go func() {
			ran <- exec.Run(ctx, "command", frames)
		}()

		require.Equal(t, []byte("first"), (<-frames).Data)
		cancel()
		require.ErrorIs(t, <-ran, context.Canceled)
		close(frames)

		close(write)
		<-written
		_ = exec.Close()
	}
}

func serveOutput(t *testing.T, conn net.Conn, write <-chan struct{}, written chan<- struct{}) {
	defer close(written)

	_, privateKey, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(privateKey)
	require.NoError(t, err)
	config := &ssh.ServerConfig{NoClientAuth: true}
	config.AddHostKey(signer)

	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)

	newChannel, ok := <-channels
	if !ok {
		return
	}
	channel, channelRequests, err := newChannel.Accept()
	require.NoError(t, err)

	for request := range channelRequests {
		_ = request.Reply(request.Type == "exec", nil)

		if request.Type == "exec" {
			break
		}
	}
	go ssh.DiscardRequests(channelRequests)

	_, _ = channel.Write([]byte("first"))
	<-write
	_, _ = channel.Write([]byte("second"))
	time.Sleep(10 * time.Millisecond)
}
