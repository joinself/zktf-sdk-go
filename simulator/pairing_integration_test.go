//go:build integration

package simulator_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/joinself/zktf-sdk-go/account"
	"github.com/joinself/zktf-sdk-go/credential"
	"github.com/joinself/zktf-sdk-go/event"
	"github.com/joinself/zktf-sdk-go/identity"
	"github.com/joinself/zktf-sdk-go/keypair/signing"
	"github.com/joinself/zktf-sdk-go/message"
	simulator "github.com/joinself/zktf-sdk-go/simulator"
)

func pairingServer(t *testing.T, network *simulator.Network, paired chan<- *signing.PublicKey) *account.Account {
	return messagingServer(t, network, paired, nil)
}

func messagingServer(t *testing.T, network *simulator.Network, paired chan<- *signing.PublicKey, messages chan<- *message.Message) *account.Account {
	t.Helper()

	connected := make(chan struct{}, 1)
	acc, err := account.New(account.Config{
		Target: &account.Target{
			Network:         account.NetworkDevelopment,
			RPCEndpoint:     network.RPCEndpoint(),
			ObjectEndpoint:  network.ObjectEndpoint(),
			BlobEndpoint:    network.BlobEndpoint(),
			MessageEndpoint: network.MessagingEndpoint(),
		},
		PairingRoles: identity.KeyRoleMessaging | identity.KeyRoleAuthentication | identity.KeyRoleAssertion,
		PairingLabel: "pairing-test",
	}, account.Callbacks{
		OnStatus: func(s *event.Status) {
			if s.Kind() == event.StatusConnected {
				select {
				case connected <- struct{}{}:
				default:
				}
			}
		},
		OnEvent: func(b *event.Batch) event.Delivered {
			for _, e := range b.Events() {
				if e.Kind() == event.KindPaired && paired != nil {
					paired <- e.PairedApplication()
				}
				if e.Kind() == event.KindMessage && messages != nil {
					select {
					case messages <- e.Message():
					default:
					}
				}
			}
			return event.Done()
		},
	})
	if err != nil {
		t.Fatalf("account: %v", err)
	}
	t.Cleanup(acc.Close)

	select {
	case <-connected:
	case <-time.After(10 * time.Second):
		t.Fatal("account did not connect")
	}

	return acc
}

func TestSetupPairingOffer(t *testing.T) {
	network := simulator.NewEphemeralNetwork()
	acc := pairingServer(t, network, nil)

	offer, err := acc.SetupPairingOffer()
	if err != nil {
		t.Fatalf("setup pairing offer: %v", err)
	}
	code, ok := strings.CutPrefix(offer, "ZKTFPAIR1:")
	if !ok {
		t.Fatalf("want a ZKTFPAIR1: offer, got %q", offer)
	}
	anonymous, err := message.AnonymousMessageDecode(code)
	if err != nil {
		t.Fatalf("decode offer: %v", err)
	}
	request, err := message.DiscoveryRequestDecode(anonymous.Content())
	if err != nil {
		t.Fatalf("decode discovery request: %v", err)
	}
	if request.FromAddress() == nil {
		t.Fatal("want the offer to carry the server's address")
	}
	if request.KeyPackage() != nil {
		t.Fatal("want no key package in a server offer")
	}

	again, err := acc.SetupPairingOffer()
	if err != nil {
		t.Fatalf("setup pairing offer again: %v", err)
	}
	if again != offer {
		t.Fatal("want the pending offer reused")
	}

	unicode, err := acc.SetupPairingQR(message.QRUnicode)
	if err != nil {
		t.Fatalf("setup pairing qr: %v", err)
	}
	if len(unicode) == 0 {
		t.Fatal("want a unicode qr rendering")
	}

	svg, err := acc.SetupPairingQR(message.QRSVG)
	if err != nil {
		t.Fatalf("setup pairing svg: %v", err)
	}
	if !bytes.Contains(svg, []byte("<svg")) {
		t.Fatal("want an svg qr rendering")
	}
}

func TestApplicationPair(t *testing.T) {
	network := simulator.NewEphemeralNetwork()

	app, err := network.ApplicationCreate("Acme Ltd", "Acme Test")
	if err != nil {
		t.Fatalf("application create: %v", err)
	}
	sibling, err := network.ApplicationCreate("Acme Ltd", "Acme Admin")
	if err != nil {
		t.Fatalf("second application create: %v", err)
	}
	if bytes.Equal(app.Bytes(), sibling.Bytes()) {
		t.Fatal("want distinct applications")
	}
	if _, err := network.ApplicationCreate("Other Ltd", "Acme Test"); err == nil {
		t.Fatal("want a duplicate application name rejected")
	}

	paired := make(chan *signing.PublicKey, 1)
	acc := pairingServer(t, network, paired)

	offer, err := acc.SetupPairingOffer()
	if err != nil {
		t.Fatalf("setup pairing offer: %v", err)
	}
	if err := network.ApplicationPair("Missing", offer); err == nil {
		t.Fatal("want an unknown application rejected")
	}
	if err := network.ApplicationPair("Acme Test", offer); err != nil {
		t.Fatalf("application pair: %v", err)
	}

	select {
	case application := <-paired:
		if !bytes.Equal(application.Bytes(), app.Bytes()) {
			t.Fatal("want the server paired to the application")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("server did not report paired")
	}
}

func TestInterceptFromPairedApplication(t *testing.T) {
	network := simulator.NewEphemeralNetwork()

	app, err := network.ApplicationCreate("Acme Ltd", "Acme Test")
	if err != nil {
		t.Fatalf("application create: %v", err)
	}

	paired := make(chan *signing.PublicKey, 1)
	messages := make(chan *message.Message, 16)
	acc := messagingServer(t, network, paired, messages)

	offer, err := acc.SetupPairingOffer()
	if err != nil {
		t.Fatalf("setup pairing offer: %v", err)
	}
	if err := network.ApplicationPair("Acme Test", offer); err != nil {
		t.Fatalf("application pair: %v", err)
	}
	select {
	case <-paired:
	case <-time.After(30 * time.Second):
		t.Fatal("server did not report paired")
	}

	user := simulator.NewDevice(network)
	if err := user.Register(app); err != nil {
		t.Fatalf("register: %v", err)
	}

	pairwise, err := user.PairwiseAddress(app)
	if err != nil {
		t.Fatalf("pairwise address: %v", err)
	}
	address, err := user.Address()
	if err != nil {
		t.Fatalf("address: %v", err)
	}
	if bytes.Equal(pairwise.Bytes(), address.Bytes()) {
		t.Fatal("want a pairwise address distinct from the device address")
	}
	if _, err := user.PairwiseAddress(address); err == nil {
		t.Fatal("want no pairwise address for an unknown counterparty")
	}

	var from *signing.PublicKey
	select {
	case m := <-messages:
		from = m.From()
	case <-time.After(10 * time.Second):
		t.Fatal("server did not hear from the registered device")
	}

	pending, err := user.InterceptWhen(simulator.MatchAll(
		simulator.MatchFromIdentity(app),
		simulator.MatchContentType(simulator.ContentChat),
	))
	if err != nil {
		t.Fatalf("intercept when: %v", err)
	}

	chat, err := message.NewChat().Message("hello").Finish()
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	if err := acc.MessageSend(from, chat); err != nil {
		t.Fatalf("send: %v", err)
	}

	elsewhere, err := user.InterceptWhen(simulator.MatchContentType(simulator.ContentExchangeRequest))
	if err != nil {
		t.Fatalf("intercept when: %v", err)
	}
	defer elsewhere.Cancel()

	index, intercepted, err := simulator.WaitAny(10*time.Second, elsewhere, pending)
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	if index != 1 || intercepted == nil {
		t.Fatalf("want the chat from the paired application intercepted, got index %d", index)
	}
}

func TestInterceptWaitsEndWhenCancelled(t *testing.T) {
	network := simulator.NewEphemeralNetwork()
	device := simulator.NewDevice(network)

	intercept := func() *simulator.InterceptedFuture {
		future, err := device.InterceptWhen(simulator.MatchContentType(simulator.ContentChat))
		if err != nil {
			t.Fatalf("intercept when: %v", err)
		}
		return future
	}
	quickly := func(started time.Time) {
		t.Helper()
		if elapsed := time.Since(started); elapsed > 5*time.Second {
			t.Fatalf("wait took %v", elapsed)
		}
	}

	first, second := intercept(), intercept()
	index, got, err := simulator.WaitAny(100*time.Millisecond, first, second)
	if index != -1 || got != nil || err != nil {
		t.Fatalf("want a timeout, got index %d, %v, %v", index, got, err)
	}

	started := time.Now()
	time.AfterFunc(100*time.Millisecond, second.Cancel)
	index, _, err = simulator.WaitAny(30*time.Second, first, second)
	if index != 1 || !errors.Is(err, simulator.ErrCancelled) {
		t.Fatalf("want the second future cancelled, got index %d, %v", index, err)
	}
	quickly(started)

	started = time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := first.WaitContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the deadline, got %v", err)
	}
	quickly(started)

	started = time.Now()
	pending := intercept()
	time.AfterFunc(100*time.Millisecond, device.Close)
	if _, err := pending.Wait(30 * time.Second); !errors.Is(err, simulator.ErrCancelled) {
		t.Fatalf("want closing the device to end the wait, got %v", err)
	}
	quickly(started)
}

func applicationUser(t *testing.T) (*account.Account, *simulator.Device) {
	t.Helper()

	acc, users := applicationUsers(t, 1)
	return acc, users[0]
}

func applicationUsers(t *testing.T, count int) (*account.Account, []*simulator.Device) {
	t.Helper()

	network := simulator.NewEphemeralNetwork()
	app, err := network.ApplicationCreate("Acme Ltd", "Acme Test")
	if err != nil {
		t.Fatalf("application create: %v", err)
	}

	paired := make(chan *signing.PublicKey, 1)
	acc := pairingServer(t, network, paired)
	offer, err := acc.SetupPairingOffer()
	if err != nil {
		t.Fatalf("setup pairing offer: %v", err)
	}
	if err := network.ApplicationPair("Acme Test", offer); err != nil {
		t.Fatalf("application pair: %v", err)
	}
	select {
	case <-paired:
	case <-time.After(30 * time.Second):
		t.Fatal("server did not report paired")
	}

	users := make([]*simulator.Device, count)
	for i := range users {
		user := simulator.NewDevice(network)
		t.Cleanup(user.Close)
		if err := user.Expect(simulator.MatchAny(), simulator.Accept()); err != nil {
			t.Fatalf("expect: %v", err)
		}
		if err := user.Register(app); err != nil {
			t.Fatalf("register: %v", err)
		}
		users[i] = user
	}

	return acc, users
}

func credentialTypes(t *testing.T, encoded [][]byte) []string {
	t.Helper()

	var types []string
	for _, e := range encoded {
		decoded, err := credential.Decode(e)
		if err != nil {
			t.Fatalf("decode credential: %v", err)
		}
		types = append(types, decoded.Types()...)
	}
	return types
}

func hasType(types []string, want string) bool {
	for _, kind := range types {
		if kind == want {
			return true
		}
	}
	return false
}

func mintController(t *testing.T, user *simulator.Device) (*signing.PublicKey, *simulator.MintedIdentity) {
	t.Helper()

	identifier, err := user.SigningKeyCreate()
	if err != nil {
		t.Fatalf("signing key create: %v", err)
	}

	subject := identity.AddressZktf(identifier)
	unsigned, err := credential.NewBuilder().
		Type("VerifiableCredential", "OrganisationCredential").
		Issuer(subject).
		Subject(subject).
		Claim("organisationName", "Example Ltd").
		ValidFrom(time.Now()).
		SignWith(identifier, time.Now()).
		Finish()
	if err != nil {
		t.Fatalf("build credential: %v", err)
	}
	encoded, err := unsigned.Encode()
	if err != nil {
		t.Fatalf("encode credential: %v", err)
	}

	minted, err := user.MintControllerIdentity(identifier, encoded)
	if err != nil {
		t.Fatalf("mint controller identity: %v", err)
	}
	return identifier, minted
}

func TestMintControllerIdentityReturnsLivenessAndAnchor(t *testing.T) {
	_, user := applicationUser(t)
	identifier, minted := mintController(t, user)

	if len(minted.Credential) == 0 {
		t.Fatal("want the signed credential")
	}
	if len(minted.Liveness) != 1 || !hasType(credentialTypes(t, minted.Liveness), "LivenessAndFacialComparisonCredential") {
		t.Fatalf("want one liveness credential, got %v", credentialTypes(t, minted.Liveness))
	}
	if len(minted.Anchors) != 1 || !hasType(credentialTypes(t, minted.Anchors), "BiometricAnchorCredential") {
		t.Fatalf("want one biometric anchor credential, got %v", credentialTypes(t, minted.Anchors))
	}

	anchor, err := user.ControllerAnchor(identifier, 10*time.Second)
	if err != nil {
		t.Fatalf("controller anchor: %v", err)
	}
	if !bytes.Equal(anchor, minted.Anchors[0]) {
		t.Fatal("want the returned anchor to be the controller's anchor")
	}
}

func TestSignIdentityReturnsLivenessAndAnchor(t *testing.T) {
	acc, user := applicationUser(t)
	controller, _ := mintController(t, user)

	document, err := acc.IdentityResolve(identity.AddressZktf(controller))
	if err != nil {
		t.Fatalf("resolve controller: %v", err)
	}
	invocation := document.SigningKeys(identity.WithRoles(identity.KeyRoleInvocation))
	assertion := document.SigningKeys(identity.WithRoles(identity.KeyRoleAssertion))
	if len(invocation) == 0 || len(assertion) == 0 {
		t.Fatal("want controller invocation and assertion keys")
	}

	organisation, err := user.SigningKeyCreate()
	if err != nil {
		t.Fatalf("organisation identifier: %v", err)
	}
	method := uint16(identity.AddressMethodZktf)
	operation, err := identity.NewOperationBuilder().
		ID(organisation).
		Sequence(0).
		Timestamp(time.Now()).
		GrantSigningReferenced(method, controller, invocation[0], document.Commitment(), identity.KeyRoleInvocation).
		GrantSigningReferenced(method, controller, assertion[0], document.Commitment(), identity.KeyRoleAssertion).
		Weight(invocation[0], identity.KeyRoleInvocation, 1).
		Threshold(identity.KeyRoleInvocation, 1).
		Finish()
	if err != nil {
		t.Fatalf("build operation: %v", err)
	}

	signed, err := user.SignIdentity(operation, nil)
	if err != nil {
		t.Fatalf("sign identity: %v", err)
	}
	if len(signed.Operation) == 0 {
		t.Fatal("want the signed operation")
	}
	if len(signed.Liveness) != 1 || !hasType(credentialTypes(t, signed.Liveness), "LivenessAndFacialComparisonCredential") {
		t.Fatalf("want one liveness credential, got %v", credentialTypes(t, signed.Liveness))
	}
	if len(signed.Anchors) != 1 || !hasType(credentialTypes(t, signed.Anchors), "BiometricAnchorCredential") {
		t.Fatalf("want one biometric anchor credential, got %v", credentialTypes(t, signed.Anchors))
	}
}

func TestSignIdentityAddsReferencedController(t *testing.T) {
	acc, users := applicationUsers(t, 2)
	founder, joiner := users[0], users[1]
	founderController, _ := mintController(t, founder)
	joinerController, _ := mintController(t, joiner)

	invocationOf := func(controller *signing.PublicKey) (*signing.PublicKey, []byte) {
		document, err := acc.IdentityResolve(identity.AddressZktf(controller))
		if err != nil {
			t.Fatalf("resolve controller: %v", err)
		}
		keys := document.SigningKeys(identity.WithRoles(identity.KeyRoleInvocation))
		if len(keys) == 0 {
			t.Fatal("want a controller invocation key")
		}
		return keys[0], document.Commitment()
	}
	founderKey, founderCommitment := invocationOf(founderController)
	joinerKey, joinerCommitment := invocationOf(joinerController)

	organisation, err := founder.SigningKeyCreate()
	if err != nil {
		t.Fatalf("organisation identifier: %v", err)
	}
	method := uint16(identity.AddressMethodZktf)
	create, err := identity.NewOperationBuilder().
		ID(organisation).
		Sequence(0).
		Timestamp(time.Now()).
		GrantSigningReferenced(method, founderController, founderKey, founderCommitment, identity.KeyRoleInvocation).
		Finish()
	if err != nil {
		t.Fatalf("build create: %v", err)
	}
	created, err := founder.SignIdentity(create, nil)
	if err != nil {
		t.Fatalf("sign create: %v", err)
	}
	decoded, err := identity.DecodeOperation(organisation, created.Operation)
	if err != nil {
		t.Fatalf("decode create: %v", err)
	}
	if err := acc.IdentityExecute(decoded); err != nil {
		t.Fatalf("execute create: %v", err)
	}

	document, err := acc.IdentityResolve(identity.AddressZktf(organisation))
	if err != nil {
		t.Fatalf("resolve organisation: %v", err)
	}
	update, err := document.Create().
		Timestamp(time.Now().Add(time.Second)).
		GrantSigningReferenced(method, joinerController, joinerKey, joinerCommitment, identity.KeyRoleInvocation).
		Finish()
	if err != nil {
		t.Fatalf("build update: %v", err)
	}

	var merged *identity.Operation
	for _, user := range []*simulator.Device{founder, joiner} {
		signed, err := user.SignIdentity(update, nil)
		if err != nil {
			t.Fatalf("sign update: %v", err)
		}
		if len(signed.Liveness) != 1 {
			t.Fatalf("want one liveness credential, got %d", len(signed.Liveness))
		}
		decoded, err := identity.DecodeOperation(organisation, signed.Operation)
		if err != nil {
			t.Fatalf("decode update: %v", err)
		}
		if merged == nil {
			merged = decoded
		} else if err := merged.Merge(decoded); err != nil {
			t.Fatalf("merge: %v", err)
		}
	}
	if err := acc.IdentityExecute(merged); err != nil {
		t.Fatalf("execute update: %v", err)
	}

	document, err = acc.IdentityResolve(identity.AddressZktf(organisation))
	if err != nil {
		t.Fatalf("resolve organisation: %v", err)
	}
	if got := len(document.SigningKeys(identity.WithRoles(identity.KeyRoleInvocation))); got != 2 {
		t.Fatalf("want 2 invocation keys, got %d", got)
	}

	commitments := map[string][]byte{
		string(founderKey.Bytes()): founderCommitment,
		string(joinerKey.Bytes()):  joinerCommitment,
	}
	for _, description := range document.Descriptions() {
		reference := description.AsReference()
		if reference == nil {
			continue
		}
		want, ok := commitments[string(reference.AsSigning().Bytes())]
		if !ok {
			continue
		}
		if !bytes.Equal(reference.Commitment(), want) {
			t.Fatalf("reference commitment %x, want %x", reference.Commitment(), want)
		}
		delete(commitments, string(reference.AsSigning().Bytes()))
	}
	if len(commitments) != 0 {
		t.Fatalf("missing %d controller references", len(commitments))
	}
}

func TestDiscoveryResponseEchoesAChosenRequestID(t *testing.T) {
	network := simulator.NewEphemeralNetwork()
	app, err := network.ApplicationCreate("Acme Ltd", "Acme Test")
	if err != nil {
		t.Fatalf("application create: %v", err)
	}

	paired := make(chan *signing.PublicKey, 1)
	messages := make(chan *message.Message, 64)
	acc := messagingServer(t, network, paired, messages)
	offer, err := acc.SetupPairingOffer()
	if err != nil {
		t.Fatalf("setup pairing offer: %v", err)
	}
	if err := network.ApplicationPair("Acme Test", offer); err != nil {
		t.Fatalf("application pair: %v", err)
	}
	select {
	case <-paired:
	case <-time.After(30 * time.Second):
		t.Fatal("server did not report paired")
	}

	user := simulator.NewDevice(network)
	t.Cleanup(user.Close)
	if err := user.Expect(simulator.MatchAny(), simulator.Accept()); err != nil {
		t.Fatalf("expect: %v", err)
	}
	if err := user.Register(app); err != nil {
		t.Fatalf("register: %v", err)
	}

	inbox, err := acc.InboxDefault()
	if err != nil {
		t.Fatalf("inbox: %v", err)
	}
	kp, err := acc.GroupNegotiateOutOfBand(inbox, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("key package: %v", err)
	}

	id := append([]byte{0x5a, 0x01}, bytes.Repeat([]byte{0x7f}, 18)...)
	content, err := message.NewDiscoveryRequest().
		ID(id).
		DocumentAddress(app).
		KeyPackage(kp).
		Expires(time.Now().Add(time.Hour)).
		Finish()
	if err != nil {
		t.Fatalf("discovery request: %v", err)
	}

	qr := message.NewAnonymousMessage(content)
	if !bytes.Equal(qr.ID(), id) {
		t.Fatalf("qr id = %x, want %x", qr.ID(), id)
	}
	code, err := qr.Encode()
	if err != nil {
		t.Fatalf("encode qr: %v", err)
	}

	if err := user.Scan(code); err != nil {
		t.Fatalf("scan: %v", err)
	}

	deadline := time.After(30 * time.Second)
	for {
		select {
		case m := <-messages:
			if m.Content().Type() != message.ContentDiscoveryResponse {
				continue
			}
			response, err := message.DiscoveryResponseDecode(m.Content())
			if err != nil {
				t.Fatalf("decode discovery response: %v", err)
			}
			if !bytes.Equal(response.ResponseTo(), id) {
				t.Fatalf("response to = %x, want %x", response.ResponseTo(), id)
			}
			return
		case <-deadline:
			t.Fatal("server did not receive a discovery response")
		}
	}
}
