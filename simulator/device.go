package simulator

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"unsafe"

	"github.com/joinself/zktf-sdk-go/credential"
	"github.com/joinself/zktf-sdk-go/identity"
	"github.com/joinself/zktf-sdk-go/internal/ffi"
	"github.com/joinself/zktf-sdk-go/internal/simffi"
	"github.com/joinself/zktf-sdk-go/keypair/signing"
	"github.com/joinself/zktf-sdk-go/message"
)

// ContentType selects a message content type for MatchContentType.
type ContentType uint32

const (
	ContentUnknown           ContentType = ContentType(simffi.ContentUnknown)
	ContentCustom            ContentType = ContentType(simffi.ContentCustom)
	ContentChat              ContentType = ContentType(simffi.ContentChat)
	ContentReceipt           ContentType = ContentType(simffi.ContentReceipt)
	ContentCredential        ContentType = ContentType(simffi.ContentCredential)
	ContentIntroduction      ContentType = ContentType(simffi.ContentIntroduction)
	ContentDiscoveryRequest  ContentType = ContentType(simffi.ContentDiscoveryRequest)
	ContentDiscoveryResponse ContentType = ContentType(simffi.ContentDiscoveryResponse)
	ContentExchangeRequest   ContentType = ContentType(simffi.ContentExchangeRequest)
	ContentExchangeResponse  ContentType = ContentType(simffi.ContentExchangeResponse)
)

// Match selects which incoming messages a rule or intercept applies to. Every
// criterion must hold; MatchAny has none.
type Match struct {
	criteria []simffi.Criterion
}

// MatchAny matches every incoming message.
func MatchAny() Match { return Match{} }

// MatchContentType matches messages of a given content type.
func MatchContentType(ct ContentType) Match {
	return Match{criteria: []simffi.Criterion{{Kind: simffi.CriterionContentType, ContentType: simffi.ContentType(ct)}}}
}

// MatchRequestID matches the message carrying a specific request id.
func MatchRequestID(id []byte) Match {
	return Match{criteria: []simffi.Criterion{{Kind: simffi.CriterionRequestID, Bytes: id}}}
}

func MatchFrom(sender *signing.PublicKey) Match {
	return Match{criteria: []simffi.Criterion{{Kind: simffi.CriterionFrom, Bytes: sender.Bytes()}}}
}

func MatchFromIdentity(identity *signing.PublicKey) Match {
	return Match{criteria: []simffi.Criterion{{Kind: simffi.CriterionFromIdentity, Bytes: identity.Bytes()}}}
}

func MatchTo(recipient *signing.PublicKey) Match {
	return Match{criteria: []simffi.Criterion{{Kind: simffi.CriterionTo, Bytes: recipient.Bytes()}}}
}

func MatchAll(matches ...Match) Match {
	var all Match
	for _, m := range matches {
		all.criteria = append(all.criteria, m.criteria...)
	}
	return all
}

// Behaviour is how the device reacts to a matched message. Build one with
// Accept, Reject, or Ignore, optionally deferred with After.
type Behaviour struct {
	action simffi.Behaviour
	delay  time.Duration
}

// Accept drives the matched workflow to completion with simulated user consent.
func Accept() Behaviour { return Behaviour{action: simffi.BehaveAccept} }

// Reject responds to the matched workflow with a rejection.
func Reject() Behaviour { return Behaviour{action: simffi.BehaveReject} }

// Ignore drops the matched message without responding.
func Ignore() Behaviour { return Behaviour{action: simffi.BehaveIgnore} }

// After defers the behaviour by d before it is applied.
func (b Behaviour) After(d time.Duration) Behaviour {
	b.delay = d
	return b
}

// Intercepted is a message Intercept diverted to the caller. The device has
// taken no action on it.
type Intercepted struct {
	From    *signing.PublicKey
	To      *signing.PublicKey
	Content *message.Content

	device *Device
}

// Respond answers the intercepted request with outcomes, correlating the reply
// to it: the response goes back to its sender, carries its id in ResponseTo,
// and each outcome is tagged with the action it answers.
func (i *Intercepted) Respond(outcomes ...*message.Outcome) error {
	response := message.NewExchangeResponse().
		ID(i.Content.ID()).
		ResponseTo(i.Content.ID()).
		Status(message.StatusCreated)

	for _, outcome := range outcomes {
		response.Outcome(outcome)
	}

	content, err := response.Finish()
	if err != nil {
		return err
	}

	return i.device.Send(i.From, content)
}

// Actions returns the actions of the intercepted exchange request, so a caller
// can read what is being asked and tag its outcomes with the matching id.
func (i *Intercepted) Actions() ([]*message.Action, error) {
	request, err := message.ExchangeRequestDecode(i.Content)
	if err != nil {
		return nil, err
	}

	return request.Actions()
}

func (c ContentType) message() (message.ContentType, error) {
	switch c {
	case ContentCustom:
		return message.ContentCustom, nil
	case ContentChat:
		return message.ContentChat, nil
	case ContentReceipt:
		return message.ContentReceipt, nil
	case ContentCredential:
		return message.ContentCredential, nil
	case ContentIntroduction:
		return message.ContentIntroduction, nil
	case ContentDiscoveryRequest:
		return message.ContentDiscoveryRequest, nil
	case ContentDiscoveryResponse:
		return message.ContentDiscoveryResponse, nil
	case ContentExchangeRequest:
		return message.ContentExchangeRequest, nil
	case ContentExchangeResponse:
		return message.ContentExchangeResponse, nil
	default:
		return message.ContentUnknown, fmt.Errorf("simulator: cannot decode content type %d", c)
	}
}

// LogLevel selects the native log verbosity for a device's account. Values
// mirror the native zktf_log_level (1..5); the zero value is treated as
// LogError (quiet) by the native layer.
type LogLevel uint32

const (
	LogError LogLevel = iota + 1
	LogWarn
	LogInfo
	LogDebug
	LogTrace
)

// Option configures a device at construction time.
type Option func(*options)

type options struct {
	logLevel LogLevel
}

// WithLogLevel sets the native log verbosity for the device's account. Logs are
// written to stderr, prefixed with the account id, so multiple devices in one
// process can be told apart. Defaults to LogError (effectively quiet).
func WithLogLevel(level LogLevel) Option {
	return func(o *options) { o.logLevel = level }
}

func collectOptions(opts []Option) options {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// Device is a simulated mobile client. Register rules with Expect before
// driving a workflow; the device auto-responds to matching messages on a
// background thread.
type Device struct {
	h *simffi.Device
}

// NewDevice creates a device with its own account connected to the network.
func NewDevice(network *Network, opts ...Option) *Device {
	o := collectOptions(opts)
	return &Device{h: simffi.NewDevice(network.h, uint32(o.logLevel))}
}

// AttachDevice creates a device attached to a real, test-deployed backend at
// the given endpoints. The device always uses test trust anchors, so it can
// only interoperate with test networks — there is no way to target production.
func AttachDevice(rpcEndpoint, objectEndpoint, blobEndpoint, messagingEndpoint string, opts ...Option) *Device {
	o := collectOptions(opts)
	return &Device{h: simffi.DeviceAttach(rpcEndpoint, objectEndpoint, blobEndpoint, messagingEndpoint, uint32(o.logLevel))}
}

// Expect registers an auto-response rule. Rules are evaluated in registration
// order; the first match wins.
func (d *Device) Expect(m Match, b Behaviour) error {
	return d.h.ExpectMatch(m.criteria, b.action, uint64(b.delay/time.Millisecond))
}

func (d *Device) PairwiseAddress(counterparty *signing.PublicKey) (*signing.PublicKey, error) {
	b, err := d.h.PairwiseAddress(counterparty.Bytes())
	if err != nil {
		return nil, err
	}
	return signing.FromBytes(b)
}

// Address returns the device's zktf address.
func (d *Device) Address() (*signing.PublicKey, error) {
	b, err := d.h.Address()
	if err != nil {
		return nil, err
	}
	return signing.FromBytes(b)
}

// Inbox returns the device's messaging inbox public key.
func (d *Device) Inbox() (*signing.PublicKey, error) {
	b, err := d.h.Inbox()
	if err != nil {
		return nil, err
	}
	return signing.FromBytes(b)
}

// Register drives the registration workflow against counterparty. It blocks
// until the workflow completes, is rejected, or times out.
func (d *Device) Register(counterparty *signing.PublicKey) error {
	return d.h.Register(counterparty.Bytes())
}

func (d *Device) Found(counterparty *signing.PublicKey, invitation []byte, timeout time.Duration) error {
	return d.h.Found(counterparty.Bytes(), invitation, timeout)
}

// Connect drives the pairwise connect workflow against counterparty. It blocks
// until the workflow completes, is rejected, or times out.
func (d *Device) Connect(counterparty *signing.PublicKey) error {
	return d.h.Connect(counterparty.Bytes())
}

func (d *Device) AcquireEmail(email string) error {
	return d.h.AcquireEmail(email)
}

// Send delivers content to an address, as the application layer would after
// deciding how to answer a request the device left alone.
func (d *Device) Send(to *signing.PublicKey, content *message.Content) error {
	c := ffi.ContentOf(content)
	defer runtime.KeepAlive(c)
	return d.h.Send(to.Bytes(), c.Pointer())
}

// Scan consumes an anonymous message, such as the discovery QR a portal shows
// to start a login.
func (d *Device) Scan(anonymousMessage []byte) error {
	return d.h.Scan(anonymousMessage)
}

// ErrCancelled is returned by a wait on a future that was cancelled, or whose
// device was closed.
var ErrCancelled = simffi.ErrCancelled

// InterceptedFuture is a pending diverted message. Resolve it with Wait,
// WaitContext or WaitAny, or discard it with Cancel, which also wakes any wait
// on it.
type InterceptedFuture struct {
	f      *simffi.InterceptedFuture
	device *Device
}

// Intercept diverts the message carrying requestID to the caller instead of
// driving a workflow for it, and returns the handle it arrives on. Arm it
// before the request is sent, so nothing is missed between arrival and the
// wait. The device does nothing further, so the caller answers it the way the
// host application would.
func (d *Device) Intercept(requestID []byte) *InterceptedFuture {
	f := d.h.Intercept(requestID)
	if f == nil {
		return nil
	}
	return &InterceptedFuture{f: f, device: d}
}

func (d *Device) InterceptWhen(m Match) (*InterceptedFuture, error) {
	f, err := d.h.InterceptMatch(m.criteria)
	if err != nil {
		return nil, err
	}
	return &InterceptedFuture{f: f, device: d}, nil
}

// Wait blocks until the message is diverted or timeout elapses, returning nil
// on timeout. A zero timeout waits indefinitely. It returns ErrCancelled if
// the future is cancelled or its device closed meanwhile. Consumes the handle.
func (i *InterceptedFuture) Wait(timeout time.Duration) (*Intercepted, error) {
	raw, err := i.f.Wait(uint64(timeout.Milliseconds()))
	if err != nil || raw == nil {
		return nil, err
	}
	return i.decode(raw)
}

// WaitContext is Wait bounded by ctx instead of a timeout, returning ctx.Err()
// once ctx is done. Consumes the handle.
func (i *InterceptedFuture) WaitContext(ctx context.Context) (*Intercepted, error) {
	stop := context.AfterFunc(ctx, i.Cancel)
	defer stop()

	got, err := i.Wait(0)
	if errors.Is(err, ErrCancelled) && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return got, err
}

// WaitAny blocks until any of futures is diverted, one is cancelled, or
// timeout elapses. A zero timeout waits indefinitely. It returns the index of
// the future that delivered or was cancelled, or -1 and a nil message on
// timeout. Only the future that delivered is consumed; cancel the rest once
// they are no longer wanted.
func WaitAny(timeout time.Duration, futures ...*InterceptedFuture) (int, *Intercepted, error) {
	handles := make([]*simffi.InterceptedFuture, len(futures))
	for n, future := range futures {
		handles[n] = future.f
	}

	index, raw, err := simffi.WaitAny(uint64(timeout.Milliseconds()), handles...)
	if err != nil || raw == nil {
		return index, nil, err
	}

	got, err := futures[index].decode(raw)
	return index, got, err
}

func (i *InterceptedFuture) decode(raw *simffi.Intercepted) (*Intercepted, error) {
	from, err := signing.FromBytes(raw.From)
	if err != nil {
		return nil, err
	}

	to, err := signing.FromBytes(raw.To)
	if err != nil {
		return nil, err
	}

	contentType, err := ContentType(raw.ContentType).message()
	if err != nil {
		return nil, err
	}

	content, err := message.ContentDecode(contentType, raw.Content)
	if err != nil {
		return nil, err
	}

	return &Intercepted{
		From:    from,
		To:      to,
		Content: content,
		device:  i.device,
	}, nil
}

// Cancel discards the handle without taking a message, waking any wait on it.
func (i *InterceptedFuture) Cancel() { i.f.Cancel() }

// SigningKeyCreate mints a signing keypair the device retains and returns its
// address. Reserving it first is what lets a credential issued in the same
// batch as MintControllerIdentity name the identity as its issuer.
func (d *Device) SigningKeyCreate() (*signing.PublicKey, error) {
	address, err := d.h.SigningKeyCreate()
	if err != nil {
		return nil, err
	}
	return signing.FromBytes(address)
}

// MintControllerIdentity mints a free-standing anchored identity for identifier
// and signs credential as that identity, in one liveness-authorized operation.
// credential is the unsigned credential as CBOR-LD; the signed one is returned.
func (d *Device) MintControllerIdentity(identifier *signing.PublicKey, credential []byte) (*MintedIdentity, error) {
	minted, err := d.h.MintControllerIdentity(identifier.Bytes(), credential)
	if err != nil {
		return nil, err
	}
	return &MintedIdentity{
		Credential:   minted.Credential,
		Liveness:     minted.Liveness,
		Anchors:      minted.Anchors,
		Presentation: minted.Presentation,
	}, nil
}

func (d *Device) ControllerAnchor(document *signing.PublicKey, timeout time.Duration) ([]byte, error) {
	return d.h.ControllerAnchor(document.Bytes(), uint64(timeout.Milliseconds()))
}

func (d *Device) SignIdentity(operation *identity.Operation, details *credential.VerifiableCredential) (*SignedIdentity, error) {
	op := ffi.IdentityOperationOf(operation)
	defer runtime.KeepAlive(op)

	var detailsHandle unsafe.Pointer
	if details != nil {
		vc := ffi.VerifiableCredentialOf(details)
		defer runtime.KeepAlive(vc)
		detailsHandle = vc.Pointer()
	}

	signed, err := d.h.SignIdentity(op.Pointer(), detailsHandle)
	if err != nil {
		return nil, err
	}
	return &SignedIdentity{
		Operation:    signed.Operation,
		Credential:   signed.Credential,
		Liveness:     signed.Liveness,
		Anchors:      signed.Anchors,
		Presentation: signed.Presentation,
	}, nil
}

type MintedIdentity struct {
	Credential   []byte
	Liveness     [][]byte
	Anchors      [][]byte
	Presentation []byte
}

type SignedIdentity struct {
	Operation    []byte
	Credential   []byte
	Liveness     [][]byte
	Anchors      [][]byte
	Presentation []byte
}

// Close destroys the device's native account
func (d *Device) Close() {
	d.h.Close()
}
