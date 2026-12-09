package account_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/joinself/zktf-sdk-go/account"
	"github.com/joinself/zktf-sdk-go/keypair/signing"
	"github.com/joinself/zktf-sdk-go/message"
	"github.com/joinself/zktf-sdk-go/token"
)

func sendToken(t *testing.T, acc *account.Account, inbox *signing.PublicKey, expires time.Time) *token.Token {
	t.Helper()

	request, err := token.NewSend().ForAddress(inbox).Expires(expires).Finish()
	if err != nil {
		t.Fatalf("send token Finish: %v", err)
	}

	issued, err := acc.TokenIssue(request)
	if err != nil {
		t.Fatalf("TokenIssue: %v", err)
	}

	return issued
}

func TestTokenIssueSendsForAKeychainAddress(t *testing.T) {
	acc := offlineAccount(t)

	inbox, err := acc.KeychainSigningCreate()
	if err != nil {
		t.Fatalf("KeychainSigningCreate: %v", err)
	}

	expires := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	issued := sendToken(t, acc, inbox, expires)

	if issued.Kind() != token.KindSend {
		t.Fatalf("kind = %d, want send", issued.Kind())
	}

	if got := issued.Issuer(); got == nil || !bytes.Equal(got.Bytes(), inbox.Bytes()) {
		t.Fatalf("issuer = %v, want the inbox", got)
	}

	if !issued.Expires().Equal(expires) {
		t.Fatalf("expires = %v, want %v", issued.Expires(), expires)
	}
}

func TestSendTokenBuilderNeedsAnAddressAndExpiry(t *testing.T) {
	acc := offlineAccount(t)

	inbox, err := acc.KeychainSigningCreate()
	if err != nil {
		t.Fatalf("KeychainSigningCreate: %v", err)
	}

	if _, err := token.NewSend().Expires(time.Now().Add(time.Hour)).Finish(); err == nil {
		t.Fatal("expected Finish without an address to fail")
	}

	if _, err := token.NewSend().ForAddress(inbox).Finish(); err == nil {
		t.Fatal("expected Finish without an expiry to fail")
	}
}

func TestTokenIssueRefusesAnAddressOutsideTheKeychain(t *testing.T) {
	acc := offlineAccount(t)

	other := offlineAccount(t)
	foreign, err := other.KeychainSigningCreate()
	if err != nil {
		t.Fatalf("KeychainSigningCreate: %v", err)
	}

	request, err := token.NewSend().ForAddress(foreign).Expires(time.Now().Add(time.Hour)).Finish()
	if err != nil {
		t.Fatalf("send token Finish: %v", err)
	}

	if _, err := acc.TokenIssue(request); err == nil {
		t.Fatal("expected TokenIssue for a foreign address to fail")
	}
}

func TestDiscoveryRequestCarriesASendToken(t *testing.T) {
	acc := offlineAccount(t)

	inbox, err := acc.KeychainSigningCreate()
	if err != nil {
		t.Fatalf("KeychainSigningCreate: %v", err)
	}

	expires := time.Now().Add(24 * time.Hour)

	content, err := message.NewDiscoveryRequest().
		FromAddress(inbox).
		SendToken(sendToken(t, acc, inbox, expires)).
		Expires(expires).
		Finish()
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}

	if len(content.ID()) != 20 {
		t.Fatalf("id length = %d, want 20", len(content.ID()))
	}

	encoded, err := message.NewAnonymousMessage(content).EncodeAsString()
	if err != nil {
		t.Fatalf("EncodeAsString: %v", err)
	}

	decoded, err := message.AnonymousMessageDecode(encoded)
	if err != nil {
		t.Fatalf("AnonymousMessageDecode: %v", err)
	}

	request, err := message.DiscoveryRequestDecode(decoded.Content())
	if err != nil {
		t.Fatalf("DiscoveryRequestDecode: %v", err)
	}

	if got := request.FromAddress(); got == nil || !bytes.Equal(got.Bytes(), inbox.Bytes()) {
		t.Fatalf("from address = %v, want the inbox", got)
	}

	if request.KeyPackage() != nil || request.DocumentAddress() != nil {
		t.Fatal("expected no key package or document address")
	}

	if !bytes.Equal(decoded.Content().ID(), content.ID()) {
		t.Fatal("decoded request id differs from the built one")
	}
}

func TestDiscoveryRequestRefusesATokenThatIsNotASendToken(t *testing.T) {
	acc := offlineAccount(t)

	inbox, err := acc.KeychainSigningCreate()
	if err != nil {
		t.Fatalf("KeychainSigningCreate: %v", err)
	}

	raw := make([]byte, 205)
	raw[0] = 1
	raw[1] = byte(token.KindIdentity)
	copy(raw[42:75], inbox.Bytes())
	copy(raw[75:108], inbox.Bytes())
	copy(raw[108:141], inbox.Bytes())

	identity, err := token.Decode(raw)
	if err != nil {
		t.Fatalf("token.Decode: %v", err)
	}

	_, err = message.NewDiscoveryRequest().
		FromAddress(inbox).
		SendToken(identity).
		Expires(time.Now().Add(time.Hour)).
		Finish()
	if err == nil {
		t.Fatal("expected Finish with an identity token to fail")
	}
}
