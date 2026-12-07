package simffi

/*
#include <zktf-sim.h>
#include <stdlib.h>
*/
import "C"

import (
	"runtime"
	"unsafe"
)

// endpointBufLen is generous for any "ws://127.0.0.1:65535/" style endpoint.
const endpointBufLen = 256

// Network wraps a zktf_sim_network handle.
type Network struct {
	ptr *C.zktf_sim_network
}

func newNetwork(ptr *C.zktf_sim_network) *Network {
	if ptr == nil {
		return nil
	}
	n := &Network{ptr: ptr}
	runtime.AddCleanup(n, func(ptr *C.zktf_sim_network) {
		C.zktf_sim_network_destroy(ptr)
	}, n.ptr)
	return n
}

// NewNetwork allocates a simulated network on the given ports.
func NewNetwork(apiPort, objectPort, messagingPort, controlPort uint16) *Network {
	return newNetwork(C.zktf_sim_network_new(
		C.uint16_t(apiPort),
		C.uint16_t(objectPort),
		C.uint16_t(messagingPort),
		C.uint16_t(controlPort),
	))
}

// NewDefaultNetwork allocates a simulated network on the default ports.
func NewDefaultNetwork() *Network {
	return newNetwork(C.zktf_sim_network_default())
}

func (n *Network) RPCEndpoint() string {
	defer runtime.KeepAlive(n)
	buf := C.malloc(endpointBufLen)
	defer C.free(buf)
	if status(C.zktf_sim_network_rpc_endpoint(n.ptr, (*C.uint8_t)(buf), endpointBufLen)) != nil {
		return ""
	}
	return C.GoString((*C.char)(buf))
}

func (n *Network) ObjectEndpoint() string {
	defer runtime.KeepAlive(n)
	buf := C.malloc(endpointBufLen)
	defer C.free(buf)
	if status(C.zktf_sim_network_object_endpoint(n.ptr, (*C.uint8_t)(buf), endpointBufLen)) != nil {
		return ""
	}
	return C.GoString((*C.char)(buf))
}

func (n *Network) BlobEndpoint() string {
	defer runtime.KeepAlive(n)
	buf := C.malloc(endpointBufLen)
	defer C.free(buf)
	if status(C.zktf_sim_network_blob_endpoint(n.ptr, (*C.uint8_t)(buf), endpointBufLen)) != nil {
		return ""
	}
	return C.GoString((*C.char)(buf))
}

func (n *Network) MessagingEndpoint() string {
	defer runtime.KeepAlive(n)
	buf := C.malloc(endpointBufLen)
	defer C.free(buf)
	if status(C.zktf_sim_network_messaging_endpoint(n.ptr, (*C.uint8_t)(buf), endpointBufLen)) != nil {
		return ""
	}
	return C.GoString((*C.char)(buf))
}

func NewEphemeralNetwork() *Network {
	return newNetwork(C.zktf_sim_network_ephemeral())
}

func (n *Network) ControlEndpoint() string {
	defer runtime.KeepAlive(n)
	buf := C.malloc(endpointBufLen)
	defer C.free(buf)
	if status(C.zktf_sim_network_control_endpoint(n.ptr, (*C.uint8_t)(buf), endpointBufLen)) != nil {
		return ""
	}
	return C.GoString((*C.char)(buf))
}

func (n *Network) ApplicationCreate(organisationName, applicationName string) ([]byte, error) {
	defer runtime.KeepAlive(n)
	organisation := C.CString(organisationName)
	defer C.free(unsafe.Pointer(organisation))
	application := C.CString(applicationName)
	defer C.free(unsafe.Pointer(application))
	return keyBytes(func(buf *C.uint8_t) C.enum_zktf_sim_status {
		return C.zktf_sim_network_application_create(n.ptr, organisation, application, buf, signingKeyBytesLen)
	})
}

func (n *Network) ApplicationPair(applicationName, pairingCode string) error {
	defer runtime.KeepAlive(n)
	application := C.CString(applicationName)
	defer C.free(unsafe.Pointer(application))
	code := C.CString(pairingCode)
	defer C.free(unsafe.Pointer(code))
	return status(C.zktf_sim_network_application_pair(n.ptr, application, code))
}

func (n *Network) MessageCount(address []byte) int {
	defer runtime.KeepAlive(n)
	buf, length := cbytes(address)
	defer free(unsafe.Pointer(buf))
	return int(C.zktf_sim_network_message_count(n.ptr, buf, length))
}

func (n *Network) MessageBlock(address []byte) {
	defer runtime.KeepAlive(n)
	buf, length := cbytes(address)
	defer free(unsafe.Pointer(buf))
	C.zktf_sim_network_message_block(n.ptr, buf, length)
}

func (n *Network) MessageUnblock(address []byte) {
	defer runtime.KeepAlive(n)
	buf, length := cbytes(address)
	defer free(unsafe.Pointer(buf))
	C.zktf_sim_network_message_unblock(n.ptr, buf, length)
}

func (n *Network) FaultReorder(address []byte, from, until int) {
	defer runtime.KeepAlive(n)
	buf, length := cbytes(address)
	defer free(unsafe.Pointer(buf))
	C.zktf_sim_network_fault_reorder(n.ptr, buf, length, C.size_t(from), C.size_t(until))
}

func (n *Network) FaultRedeliver(address []byte, from, until int) {
	defer runtime.KeepAlive(n)
	buf, length := cbytes(address)
	defer free(unsafe.Pointer(buf))
	C.zktf_sim_network_fault_redeliver(n.ptr, buf, length, C.size_t(from), C.size_t(until))
}

func (n *Network) FaultDelete(address []byte, from, until int, preserveCommits bool) {
	defer runtime.KeepAlive(n)
	buf, length := cbytes(address)
	defer free(unsafe.Pointer(buf))
	C.zktf_sim_network_fault_delete(
		n.ptr, buf, length, C.size_t(from), C.size_t(until), C.bool(preserveCommits),
	)
}
