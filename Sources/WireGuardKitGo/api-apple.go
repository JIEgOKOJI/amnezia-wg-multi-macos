/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2018-2019 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

package main

// #include <stdlib.h>
// #include <sys/types.h>
// static void callLogger(void *func, void *ctx, int level, const char *msg)
// {
// 	((void(*)(void *, int, const char *))func)(ctx, level, msg);
// }
// typedef void (*packet_callback_t)(int32_t handle, const void *packet, int32_t length, void *ctx);
// static void callPacketCallback(packet_callback_t callback, int32_t handle, const void *packet, int32_t length, void *ctx)
// {
// 	callback(handle, packet, length, ctx);
// }
import "C"

import (
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

var loggerFunc unsafe.Pointer
var loggerCtx unsafe.Pointer

type CLogger int

func cstring(s string) *C.char {
	b, err := unix.BytePtrFromString(s)
	if err != nil {
		b := [1]C.char{}
		return &b[0]
	}
	return (*C.char)(unsafe.Pointer(b))
}

func (l CLogger) Printf(format string, args ...interface{}) {
	if uintptr(loggerFunc) == 0 {
		return
	}
	C.callLogger(loggerFunc, loggerCtx, C.int(l), cstring(fmt.Sprintf(format, args...)))
}

type tunnelHandle struct {
	*device.Device
	*device.Logger
	virtual        *virtualTUN
	forwardingDone chan struct{}
}

var tunnelHandles = make(map[int32]tunnelHandle)
var tunnelHandlesLock sync.RWMutex

type virtualTUN struct {
	events    chan tun.Event
	inbound   chan []byte
	outbound  chan []byte
	closed    chan struct{}
	closeOnce sync.Once
}

func newVirtualTUN() *virtualTUN {
	events := make(chan tun.Event, 1)
	events <- tun.EventUp
	return &virtualTUN{
		events:   events,
		inbound:  make(chan []byte, 256),
		outbound: make(chan []byte, 256),
		closed:   make(chan struct{}),
	}
}

func (t *virtualTUN) File() *os.File { return nil }

func (t *virtualTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	select {
	case packet := <-t.inbound:
		if len(packet) > len(bufs[0])-offset {
			return 0, io.ErrShortBuffer
		}
		copy(bufs[0][offset:], packet)
		sizes[0] = len(packet)
		return 1, nil
	case <-t.closed:
		return 0, io.EOF
	}
}

func (t *virtualTUN) Write(bufs [][]byte, offset int) (int, error) {
	written := 0
	for _, buffer := range bufs {
		if offset > len(buffer) {
			return written, io.ErrShortBuffer
		}
		packet := append([]byte(nil), buffer[offset:]...)
		select {
		case t.outbound <- packet:
			written++
		case <-t.closed:
			return written, io.EOF
		}
	}
	return written, nil
}

func (t *virtualTUN) MTU() (int, error) { return 1280, nil }

func (t *virtualTUN) Name() (string, error) { return "awg-virtual", nil }

func (t *virtualTUN) Events() <-chan tun.Event { return t.events }

func (t *virtualTUN) Close() error {
	t.closeOnce.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

func (t *virtualTUN) BatchSize() int { return 1 }

func getTunnelHandle(handle int32) (tunnelHandle, bool) {
	tunnelHandlesLock.RLock()
	defer tunnelHandlesLock.RUnlock()
	tunnel, ok := tunnelHandles[handle]
	return tunnel, ok
}

func storeTunnelHandle(tunnel tunnelHandle) int32 {
	tunnelHandlesLock.Lock()
	defer tunnelHandlesLock.Unlock()
	for i := int32(0); i < math.MaxInt32; i++ {
		if _, exists := tunnelHandles[i]; !exists {
			tunnelHandles[i] = tunnel
			return i
		}
	}
	return -1
}

func init() {
	signals := make(chan os.Signal)
	signal.Notify(signals, unix.SIGUSR2)
	go func() {
		buf := make([]byte, os.Getpagesize())
		for {
			select {
			case <-signals:
				n := runtime.Stack(buf, true)
				buf[n] = 0
				if uintptr(loggerFunc) != 0 {
					C.callLogger(loggerFunc, loggerCtx, 0, (*C.char)(unsafe.Pointer(&buf[0])))
				}
			}
		}
	}()
}

//export wgSetLogger
func wgSetLogger(context, loggerFn uintptr) {
	loggerCtx = unsafe.Pointer(context)
	loggerFunc = unsafe.Pointer(loggerFn)
}

//export wgTurnOn
func wgTurnOn(settings *C.char, tunFd int32) int32 {
	logger := &device.Logger{
		Verbosef: CLogger(0).Printf,
		Errorf:   CLogger(1).Printf,
	}
	dupTunFd, err := unix.Dup(int(tunFd))
	if err != nil {
		logger.Errorf("Unable to dup tun fd: %v", err)
		return -1
	}

	err = unix.SetNonblock(dupTunFd, true)
	if err != nil {
		logger.Errorf("Unable to set tun fd as non blocking: %v", err)
		unix.Close(dupTunFd)
		return -1
	}
	tun, err := tun.CreateTUNFromFile(os.NewFile(uintptr(dupTunFd), "/dev/tun"), 0)
	if err != nil {
		logger.Errorf("Unable to create new tun device from fd: %v", err)
		unix.Close(dupTunFd)
		return -1
	}
	logger.Verbosef("Attaching to interface")
	dev := device.NewDevice(tun, conn.NewStdNetBind(), logger)

	err = dev.IpcSet(C.GoString(settings))
	if err != nil {
		logger.Errorf("Unable to set IPC settings: %v", err)
		unix.Close(dupTunFd)
		return -1
	}

	dev.Up()
	logger.Verbosef("Device started")

	handle := storeTunnelHandle(tunnelHandle{Device: dev, Logger: logger})
	if handle < 0 {
		dev.Close()
		return -1
	}
	return handle
}

//export wgTurnOnVirtual
func wgTurnOnVirtual(settings *C.char, callback C.packet_callback_t, context unsafe.Pointer) int32 {
	return startVirtualDevice(C.GoString(settings), callback, context)
}

func startVirtualDevice(settings string, callback C.packet_callback_t, context unsafe.Pointer) int32 {
	logger := &device.Logger{
		Verbosef: CLogger(0).Printf,
		Errorf:   CLogger(1).Printf,
	}
	virtual := newVirtualTUN()
	dev := device.NewDevice(virtual, conn.NewStdNetBind(), logger)
	if err := dev.IpcSet(settings); err != nil {
		logger.Errorf("Unable to set IPC settings: %v", err)
		virtual.Close()
		return -1
	}

	dev.Up()
	forwardingDone := make(chan struct{})
	handle := storeTunnelHandle(tunnelHandle{Device: dev, Logger: logger, virtual: virtual, forwardingDone: forwardingDone})
	if handle < 0 {
		dev.Close()
		close(forwardingDone)
		return -1
	}

	go func() {
		defer close(forwardingDone)
		for {
			select {
			case packet := <-virtual.outbound:
				if len(packet) > 0 {
					C.callPacketCallback(callback, C.int32_t(handle), unsafe.Pointer(&packet[0]), C.int32_t(len(packet)), context)
				}
			case <-virtual.closed:
				return
			}
		}
	}()
	logger.Verbosef("Virtual device started with handle %d", handle)
	return handle
}

//export wgWritePacket
func wgWritePacket(tunnelHandle int32, packet unsafe.Pointer, length int32) int32 {
	tunnel, ok := getTunnelHandle(tunnelHandle)
	if !ok || packet == nil || length <= 0 {
		return -1
	}
	if tunnel.virtual == nil {
		return -1
	}
	data := C.GoBytes(packet, C.int(length))
	select {
	case tunnel.virtual.inbound <- data:
		return length
	case <-tunnel.virtual.closed:
		return -1
	}
}

//export wgTurnOff
func wgTurnOff(tunnelHandle int32) {
	tunnelHandlesLock.Lock()
	tunnel, ok := tunnelHandles[tunnelHandle]
	if ok {
		delete(tunnelHandles, tunnelHandle)
	}
	tunnelHandlesLock.Unlock()
	if !ok {
		return
	}
	tunnel.Close()
	if tunnel.forwardingDone != nil {
		<-tunnel.forwardingDone
	}
}

//export wgSetConfig
func wgSetConfig(tunnelHandle int32, settings *C.char) int64 {
	dev, ok := getTunnelHandle(tunnelHandle)
	if !ok {
		return 0
	}
	err := dev.IpcSet(C.GoString(settings))
	if err != nil {
		dev.Errorf("Unable to set IPC settings: %v", err)
		if ipcErr, ok := err.(*device.IPCError); ok {
			return ipcErr.ErrorCode()
		}
		return -1
	}
	return 0
}

//export wgGetConfig
func wgGetConfig(tunnelHandle int32) *C.char {
	device, ok := getTunnelHandle(tunnelHandle)
	if !ok {
		return nil
	}
	settings, err := device.IpcGet()
	if err != nil {
		return nil
	}
	return C.CString(settings)
}

//export wgBumpSockets
func wgBumpSockets(tunnelHandle int32) {
	dev, ok := getTunnelHandle(tunnelHandle)
	if !ok {
		return
	}
	go func() {
		for i := 0; i < 10; i++ {
			err := dev.BindUpdate()
			if err == nil {
				dev.SendKeepalivesToPeersWithCurrentKeypair()
				return
			}
			dev.Errorf("Unable to update bind, try %d: %v", i+1, err)
			time.Sleep(time.Second / 2)
		}
		dev.Errorf("Gave up trying to update bind; tunnel is likely dysfunctional")
	}()
}

//export wgDisableSomeRoamingForBrokenMobileSemantics
func wgDisableSomeRoamingForBrokenMobileSemantics(tunnelHandle int32) {
	dev, ok := getTunnelHandle(tunnelHandle)
	if !ok {
		return
	}
	dev.DisableSomeRoamingForBrokenMobileSemantics()
}

//export wgVersion
func wgVersion() *C.char {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return C.CString("unknown")
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/amnezia-vpn/amneziawg-go/v3" {
			parts := strings.Split(dep.Version, "-")
			if len(parts) == 3 && len(parts[2]) == 12 {
				return C.CString(parts[2][:7])
			}
			return C.CString(dep.Version)
		}
	}
	return C.CString("unknown")
}

func main() {}
