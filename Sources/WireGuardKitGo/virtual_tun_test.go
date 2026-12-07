package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestVirtualTUNReadWrite(t *testing.T) {
	tun := newVirtualTUN()
	defer tun.Close()

	outgoing := []byte{1, 2, 3, 4}
	written, err := tun.Write([][]byte{outgoing}, 0)
	if err != nil || written != 1 {
		t.Fatalf("Write() = %d, %v", written, err)
	}
	outgoing[0] = 9

	select {
	case packet := <-tun.outbound:
		if !bytes.Equal(packet, []byte{1, 2, 3, 4}) {
			t.Fatalf("Write() did not copy the packet: %v", packet)
		}
	case <-time.After(time.Second):
		t.Fatal("Write() did not forward the packet")
	}

	incoming := []byte{5, 6, 7}
	tun.inbound <- incoming
	buffer := make([]byte, 16)
	sizes := make([]int, 1)
	read, err := tun.Read([][]byte{buffer}, sizes, 2)
	if err != nil || read != 1 {
		t.Fatalf("Read() = %d, %v", read, err)
	}
	if sizes[0] != len(incoming) || !bytes.Equal(buffer[2:5], incoming) {
		t.Fatalf("Read() produced %v with size %d", buffer, sizes[0])
	}
}

func TestVirtualBackendsRunSimultaneously(t *testing.T) {
	first := startVirtualDevice("private_key="+strings.Repeat("01", 32)+"\n", nil, nil)
	if first < 0 {
		t.Fatal("Unable to start the first virtual backend")
	}
	defer wgTurnOff(first)
	second := startVirtualDevice("private_key="+strings.Repeat("02", 32)+"\n", nil, nil)
	if second < 0 {
		t.Fatal("Unable to start the second virtual backend")
	}
	defer wgTurnOff(second)
	if first == second {
		t.Fatal("Virtual backends received the same handle")
	}
	firstTunnel, firstOK := getTunnelHandle(first)
	secondTunnel, secondOK := getTunnelHandle(second)
	if !firstOK || !secondOK || firstTunnel.virtual == nil || secondTunnel.virtual == nil {
		t.Fatal("Virtual backends were not registered independently")
	}
}

func TestVirtualTUNCloseUnblocksRead(t *testing.T) {
	tun := newVirtualTUN()
	done := make(chan error, 1)
	go func() {
		_, err := tun.Read([][]byte{make([]byte, 16)}, make([]int, 1), 0)
		done <- err
	}()
	tun.Close()
	select {
	case err := <-done:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("Read() error = %v, want EOF", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Read() remained blocked after Close()")
	}
}
