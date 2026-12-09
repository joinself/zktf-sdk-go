package simffi

/*
#include <zktf-sim.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

// goBytesFromBuffer copies a zktf_sim_bytes_buffer into a Go slice and destroys
// the buffer.
func goBytesFromList(list *C.zktf_sim_bytes_list) [][]byte {
	if list == nil {
		return nil
	}
	defer C.zktf_sim_bytes_list_destroy(list)

	n := int(C.zktf_sim_bytes_list_len(list))
	out := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, C.GoBytes(
			unsafe.Pointer(C.zktf_sim_bytes_list_buf(list, C.size_t(i))),
			C.int(C.zktf_sim_bytes_list_buf_len(list, C.size_t(i))),
		))
	}
	return out
}

func goBytesFromBuffer(buf *C.zktf_sim_bytes_buffer) []byte {
	if buf == nil {
		return nil
	}
	defer C.zktf_sim_bytes_buffer_destroy(buf)

	return C.GoBytes(
		unsafe.Pointer(C.zktf_sim_bytes_buffer_buf(buf)),
		C.int(C.zktf_sim_bytes_buffer_len(buf)),
	)
}

// MatchKind mirrors zktf_sim_match_kind.
type MatchKind uint32

const (
	MatchAny         MatchKind = C.ZKTF_SIM_MATCH_ANY
	MatchContentType MatchKind = C.ZKTF_SIM_MATCH_CONTENT_TYPE
	MatchRequestID   MatchKind = C.ZKTF_SIM_MATCH_REQUEST_ID
)

// ContentType mirrors zktf_sim_content_type.
type ContentType uint32

const (
	ContentUnknown           ContentType = C.ZKTF_SIM_CONTENT_UNKNOWN
	ContentCustom            ContentType = C.ZKTF_SIM_CONTENT_CUSTOM
	ContentChat              ContentType = C.ZKTF_SIM_CONTENT_CHAT
	ContentReceipt           ContentType = C.ZKTF_SIM_CONTENT_RECEIPT
	ContentCredential        ContentType = C.ZKTF_SIM_CONTENT_CREDENTIAL
	ContentIntroduction      ContentType = C.ZKTF_SIM_CONTENT_INTRODUCTION
	ContentDiscoveryRequest  ContentType = C.ZKTF_SIM_CONTENT_DISCOVERY_REQUEST
	ContentDiscoveryResponse ContentType = C.ZKTF_SIM_CONTENT_DISCOVERY_RESPONSE
	ContentExchangeRequest   ContentType = C.ZKTF_SIM_CONTENT_EXCHANGE_REQUEST
	ContentExchangeResponse  ContentType = C.ZKTF_SIM_CONTENT_EXCHANGE_RESPONSE
)

// Behaviour mirrors zktf_sim_behaviour.
type Behaviour uint32

const (
	BehaveAccept Behaviour = C.ZKTF_SIM_BEHAVE_ACCEPT
	BehaveReject Behaviour = C.ZKTF_SIM_BEHAVE_REJECT
	BehaveIgnore Behaviour = C.ZKTF_SIM_BEHAVE_IGNORE
)

// Intercepted is a message diverted by Intercept. The device has taken no
// action on it.
type Intercepted struct {
	From        []byte
	To          []byte
	ContentType ContentType
	Content     []byte
}

// Device wraps a zktf_sim_device handle.
type Device struct {
	ptr     *C.zktf_sim_device
	cleanup runtime.Cleanup
}

func newDevice(ptr *C.zktf_sim_device) *Device {
	if ptr == nil {
		return nil
	}
	d := &Device{ptr: ptr}
	d.cleanup = runtime.AddCleanup(d, func(ptr *C.zktf_sim_device) {
		C.zktf_sim_device_destroy(ptr)
	}, d.ptr)
	return d
}

// Close destroys the native device, stopping the GC cleanup to avoid a double
// free. No-op if already closed; not safe for concurrent use.
func (d *Device) Close() {
	defer runtime.KeepAlive(d)
	if d.ptr == nil {
		return
	}
	d.cleanup.Stop()
	C.zktf_sim_device_destroy(d.ptr)
	d.ptr = nil
}

// NewDevice allocates a simulated mobile device connected to the network.
// logLevel selects the native log verbosity for this device's account.
func NewDevice(network *Network, logLevel uint32) *Device {
	defer runtime.KeepAlive(network)
	return newDevice(C.zktf_sim_device_new(network.ptr, C.uint32_t(logLevel)))
}

// DeviceAttach allocates a simulated device attached to a real, test-deployed
// backend at the given endpoints. The device always uses test trust anchors.
// Returns nil on invalid (non-UTF-8) endpoints. logLevel selects the native log
// verbosity for this device's account.
func DeviceAttach(rpcEndpoint, objectEndpoint, blobEndpoint, messagingEndpoint string, logLevel uint32) *Device {
	rpc := C.CString(rpcEndpoint)
	object := C.CString(objectEndpoint)
	blob := C.CString(blobEndpoint)
	messaging := C.CString(messagingEndpoint)
	defer free(unsafe.Pointer(rpc))
	defer free(unsafe.Pointer(object))
	defer free(unsafe.Pointer(blob))
	defer free(unsafe.Pointer(messaging))
	return newDevice(C.zktf_sim_device_attach(rpc, object, blob, messaging, C.uint32_t(logLevel)))
}

// Expect registers an auto-response rule. requestID is used only for
// MatchRequestID; contentType only for MatchContentType; a non-zero delayMs
// wraps the behaviour in a delay.
func (d *Device) Expect(kind MatchKind, contentType ContentType, requestID []byte, behaviour Behaviour, delayMs uint64) {
	defer runtime.KeepAlive(d)
	buf, length := cbytes(requestID)
	defer free(unsafe.Pointer(buf))
	C.zktf_sim_device_expect(
		d.ptr,
		C.enum_zktf_sim_match_kind(kind),
		C.enum_zktf_sim_content_type(contentType),
		buf, length,
		C.enum_zktf_sim_behaviour(behaviour),
		C.uint64_t(delayMs),
	)
}

// ErrCancelled is returned by a wait on a future that was cancelled, or whose
// device was closed.
var ErrCancelled = errors.New("simulator: wait cancelled")

// InterceptedFuture is a pending diverted message. Resolve it with Wait or
// WaitAny, or discard it with Cancel, which also wakes any wait on it.
type InterceptedFuture struct {
	mu      sync.Mutex
	ptr     *C.zktf_sim_future_intercepted
	waiters int
	closed  bool
}

func (f *InterceptedFuture) acquire() *C.zktf_sim_future_intercepted {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.waiters++
	return f.ptr
}

func (f *InterceptedFuture) release(consumed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waiters--
	if consumed {
		f.closed = true
	}
	f.freeIfIdle()
}

func (f *InterceptedFuture) freeIfIdle() {
	if f.closed && f.waiters == 0 && f.ptr != nil {
		C.zktf_sim_future_intercepted_cancel(f.ptr)
		f.ptr = nil
	}
}

// Intercept diverts the message carrying requestID and returns the handle it
// arrives on.
func (d *Device) Intercept(requestID []byte) *InterceptedFuture {
	defer runtime.KeepAlive(d)
	buf, length := cbytes(requestID)
	defer free(unsafe.Pointer(buf))

	ptr := C.zktf_sim_device_intercept(d.ptr, buf, length)
	if ptr == nil {
		return nil
	}
	return &InterceptedFuture{ptr: ptr}
}

// Wait blocks until a message is diverted or timeoutMs elapses, returning nil
// on timeout. A zero timeout waits indefinitely. Consumes the handle.
func (f *InterceptedFuture) Wait(timeoutMs uint64) (*Intercepted, error) {
	_, msg, err := WaitAny(timeoutMs, f)
	f.mu.Lock()
	f.closed = true
	f.freeIfIdle()
	f.mu.Unlock()
	return msg, err
}

// WaitAny blocks until any of futures is diverted, one is cancelled, or
// timeoutMs elapses. A zero timeout waits indefinitely. It returns the index
// of the future that resolved or was cancelled, or -1 on timeout. Only a
// future that delivered a message is consumed.
func WaitAny(timeoutMs uint64, futures ...*InterceptedFuture) (int, *Intercepted, error) {
	ptrs := make([]*C.zktf_sim_future_intercepted, len(futures))
	acquired := 0
	defer func() {
		for _, f := range futures[:acquired] {
			f.release(false)
		}
	}()

	for i, f := range futures {
		ptrs[i] = f.acquire()
		if ptrs[i] == nil {
			return i, nil, ErrCancelled
		}
		acquired++
	}
	if len(futures) == 0 {
		return -1, nil, nil
	}

	var index C.size_t
	var msg *C.zktf_sim_intercepted
	code := C.zktf_sim_future_intercepted_wait_any(
		&ptrs[0],
		C.size_t(len(ptrs)),
		C.uint64_t(timeoutMs),
		&index,
		&msg,
	)

	switch code {
	case C.ZKTF_SIM_TIMEOUT:
		return -1, nil, nil
	case C.ZKTF_SIM_CANCELLED:
		return int(index), nil, ErrCancelled
	}
	if err := status(code); err != nil {
		return -1, nil, err
	}

	futures[index].mu.Lock()
	futures[index].closed = true
	futures[index].mu.Unlock()

	intercepted, err := readIntercepted(msg)
	return int(index), intercepted, err
}

func readIntercepted(msg *C.zktf_sim_intercepted) (*Intercepted, error) {
	defer C.zktf_sim_intercepted_destroy(msg)

	from, err := keyBytes(func(buf *C.uint8_t) C.enum_zktf_sim_status {
		return C.zktf_sim_intercepted_from(msg, buf, signingKeyBytesLen)
	})
	if err != nil {
		return nil, err
	}

	to, err := keyBytes(func(buf *C.uint8_t) C.enum_zktf_sim_status {
		return C.zktf_sim_intercepted_to(msg, buf, signingKeyBytesLen)
	})
	if err != nil {
		return nil, err
	}

	var content *C.zktf_sim_bytes_buffer
	if err := status(C.zktf_sim_intercepted_content(msg, &content)); err != nil {
		return nil, err
	}

	return &Intercepted{
		From:        from,
		To:          to,
		ContentType: ContentType(C.zktf_sim_intercepted_content_type(msg)),
		Content:     goBytesFromBuffer(content),
	}, nil
}

// Cancel discards the handle without taking a message, waking any wait on it.
func (f *InterceptedFuture) Cancel() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return
	}
	f.closed = true
	if f.waiters > 0 {
		C.zktf_sim_future_intercepted_interrupt(f.ptr)
	}
	f.freeIfIdle()
}

// Send delivers content, a borrowed zktf_message_content handle owned by the
// SDK side, to the 33-byte address to.
func (d *Device) Send(to []byte, content unsafe.Pointer) error {
	defer runtime.KeepAlive(d)
	toBuf, toLen := cbytes(to)
	defer free(unsafe.Pointer(toBuf))

	return status(C.zktf_sim_device_send(d.ptr, toBuf, toLen, content))
}

// Scan consumes an anonymous message, such as a discovery QR.
func (d *Device) Scan(anonymousMessage []byte) error {
	defer runtime.KeepAlive(d)
	buf, length := cbytes(anonymousMessage)
	defer free(unsafe.Pointer(buf))

	return status(C.zktf_sim_device_scan(d.ptr, buf, length))
}

// SigningKeyCreate mints a signing keypair the device retains and returns its
// address, so a credential can name it as issuer before it exists as an identity.
func (d *Device) SigningKeyCreate() ([]byte, error) {
	defer runtime.KeepAlive(d)
	return keyBytes(func(buf *C.uint8_t) C.enum_zktf_sim_status {
		return C.zktf_sim_device_signing_key_create(d.ptr, buf, signingKeyBytesLen)
	})
}

type Minted struct {
	Credential   []byte
	Liveness     [][]byte
	Anchors      [][]byte
	Presentation []byte
}

func (d *Device) MintControllerIdentity(identifier, credential []byte) (*Minted, error) {
	defer runtime.KeepAlive(d)
	idBuf, idLen := cbytes(identifier)
	defer free(unsafe.Pointer(idBuf))
	credBuf, credLen := cbytes(credential)
	defer free(unsafe.Pointer(credBuf))

	var signed, presentation *C.zktf_sim_bytes_buffer
	var liveness, anchors *C.zktf_sim_bytes_list
	if err := status(C.zktf_sim_device_mint_controller_identity(
		d.ptr, idBuf, idLen, credBuf, credLen, &signed, &liveness, &anchors, &presentation,
	)); err != nil {
		return nil, err
	}

	return &Minted{
		Credential:   goBytesFromBuffer(signed),
		Liveness:     goBytesFromList(liveness),
		Anchors:      goBytesFromList(anchors),
		Presentation: goBytesFromBuffer(presentation),
	}, nil
}

func (d *Device) Address() ([]byte, error) {
	defer runtime.KeepAlive(d)
	return keyBytes(func(buf *C.uint8_t) C.enum_zktf_sim_status {
		return C.zktf_sim_device_address(d.ptr, buf, signingKeyBytesLen)
	})
}

func (d *Device) Inbox() ([]byte, error) {
	defer runtime.KeepAlive(d)
	return keyBytes(func(buf *C.uint8_t) C.enum_zktf_sim_status {
		return C.zktf_sim_device_inbox(d.ptr, buf, signingKeyBytesLen)
	})
}

// Register drives the registration workflow against counterparty (33-byte
// address). Blocks until the workflow completes, fails, or times out.
func (d *Device) Register(counterparty []byte) error {
	defer runtime.KeepAlive(d)
	buf, length := cbytes(counterparty)
	defer free(unsafe.Pointer(buf))
	return status(C.zktf_sim_device_register(d.ptr, buf, length))
}

func (d *Device) Found(counterparty, invitation []byte, timeout time.Duration) error {
	defer runtime.KeepAlive(d)
	cp, cpLen := cbytes(counterparty)
	defer free(unsafe.Pointer(cp))
	inv, invLen := cbytes(invitation)
	defer free(unsafe.Pointer(inv))
	return status(C.zktf_sim_device_found(d.ptr, cp, cpLen, inv, invLen, C.uint64_t(timeout.Milliseconds())))
}

// Connect drives the pairwise connect workflow against counterparty (33-byte
// public key). Blocks until the workflow completes, fails, or times out.
func (d *Device) Connect(counterparty []byte) error {
	defer runtime.KeepAlive(d)
	buf, length := cbytes(counterparty)
	defer free(unsafe.Pointer(buf))
	return status(C.zktf_sim_device_connect(d.ptr, buf, length))
}

func (d *Device) AcquireEmail(email string) error {
	defer runtime.KeepAlive(d)
	address := C.CString(email)
	defer C.free(unsafe.Pointer(address))
	return status(C.zktf_sim_device_acquire_email(d.ptr, address))
}

// keyBytes runs a getter that writes a 33-byte signing key into a caller buffer.
func keyBytes(getter func(*C.uint8_t) C.enum_zktf_sim_status) ([]byte, error) {
	buf := C.malloc(signingKeyBytesLen)
	defer C.free(buf)
	if err := status(getter((*C.uint8_t)(buf))); err != nil {
		return nil, err
	}
	return C.GoBytes(buf, signingKeyBytesLen), nil
}

func (d *Device) ControllerAnchor(document []byte, timeoutMs uint64) ([]byte, error) {
	defer runtime.KeepAlive(d)
	docBuf, docLen := cbytes(document)
	defer free(unsafe.Pointer(docBuf))

	var anchor *C.zktf_sim_bytes_buffer
	if err := status(C.zktf_sim_device_controller_anchor(
		d.ptr, docBuf, docLen, C.uint64_t(timeoutMs), &anchor,
	)); err != nil {
		return nil, err
	}

	return goBytesFromBuffer(anchor), nil
}

type Signed struct {
	Operation    []byte
	Credential   []byte
	Liveness     [][]byte
	Anchors      [][]byte
	Presentation []byte
}

func (d *Device) SignIdentity(operation, credential unsafe.Pointer) (*Signed, error) {
	defer runtime.KeepAlive(d)
	var signedOperation, signedCredential, presentation *C.zktf_sim_bytes_buffer
	var liveness, anchors *C.zktf_sim_bytes_list
	if err := status(C.zktf_sim_device_sign_identity(
		d.ptr, operation, credential, &signedOperation, &signedCredential, &liveness, &anchors, &presentation,
	)); err != nil {
		return nil, err
	}

	return &Signed{
		Operation:    goBytesFromBuffer(signedOperation),
		Credential:   goBytesFromBuffer(signedCredential),
		Liveness:     goBytesFromList(liveness),
		Anchors:      goBytesFromList(anchors),
		Presentation: goBytesFromBuffer(presentation),
	}, nil
}
