package credential_test

import (
	"testing"
	"time"

	"github.com/joinself/zktf-sdk-go/credential"
	"github.com/joinself/zktf-sdk-go/identity"
)

func TestGrantAuthorityNilSubjectsAllowsAnySubject(t *testing.T) {
	registry := credential.NewTrustedIssuerRegistry()
	issuer := identity.AddressZktf(key(t, 0x11))
	subject := identity.AddressZktf(key(t, 0x12))
	registry.AddIssuer(issuer)

	if err := registry.GrantAuthority(issuer, "EmailCredential", nil, time.Unix(10, 0), time.Time{}); err != nil {
		t.Fatalf("GrantAuthority: %v", err)
	}

	if !registry.AuthorityAt(issuer, subject, "EmailCredential", time.Unix(20, 0)) {
		t.Fatal("AuthorityAt = false for an unscoped grant, want true")
	}
}

func TestGrantAuthorityListedSubjectsOnly(t *testing.T) {
	registry := credential.NewTrustedIssuerRegistry()
	issuer := identity.AddressZktf(key(t, 0x21))
	listed := identity.AddressZktf(key(t, 0x22))
	other := identity.AddressZktf(key(t, 0x23))
	registry.AddIssuer(issuer)

	if err := registry.GrantAuthority(issuer, "EmailCredential", []*identity.Address{listed}, time.Unix(10, 0), time.Time{}); err != nil {
		t.Fatalf("GrantAuthority: %v", err)
	}

	if !registry.AuthorityAt(issuer, listed, "EmailCredential", time.Unix(20, 0)) {
		t.Fatal("AuthorityAt(listed) = false, want true")
	}
	if registry.AuthorityAt(issuer, other, "EmailCredential", time.Unix(20, 0)) {
		t.Fatal("AuthorityAt(other) = true, want false")
	}
}
