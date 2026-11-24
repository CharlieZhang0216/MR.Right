package server

import "testing"

func TestSelfReportedReachableRequiresCredentialsP0(t *testing.T) {
	for _, cred := range []string{"", "None", "obtained at runtime", "user:None", "token=undefined", "<credential>", "unknown credentials", ":", ";;;", " / = \t", "token=missing", "token=unavailable", "user:", "token=", "password=", "token=/", "token=n/a", "token=token=/", "token=token=token=token=token=token=synthetic"} {
		t.Run(cred, func(t *testing.T) {
			m := &appModel{
				Roles:   []modelRole{{Name: "admin", Access: "reachable", Credentials: cred}},
				Modules: []modelModule{{Name: "admin", Roles: []string{"admin"}, Endpoints: []string{"POST /api/admin/approve"}}},
			}
			if modelRoleReachable(m.Roles[0]) {
				t.Fatal("self-reported access accepted without usable credentials")
			}
			if missing := missingModelRoles(m); len(missing) != 1 || missing[0] != "admin" {
				t.Fatalf("missing roles=%v want admin", missing)
			}
			// Compilation must enforce this even before save/load normalization.
			for _, c := range compileTestPlan(m, budget{Workers: 1}).Cells {
				if c.Status != "gap" {
					t.Fatalf("invalid self-reported role made cell testable: %+v", c)
				}
			}
			if !promoteBoundRoles(m, nil) || m.Roles[0].Access != "missing" {
				t.Fatal("normalization must revoke unsupported reachable status")
			}
			if promoteBoundRoles(m, nil) {
				t.Fatal("normalization must be idempotent")
			}
			assets := []wbAsset{{Kind: "credential", Value: "synthetic-admin:fixture-password", Meta: `{"role":"admin"}`}}
			if !promoteBoundRoles(m, assets) || !modelRoleReachable(m.Roles[0]) {
				t.Fatal("explicit usable role binding must restore reachability")
			}
		})
	}
}

func TestUsableSyntheticCredentialsP0(t *testing.T) {
	for _, cred := range []string{"synthetic-user:fixture-password", "token=synthetic-token", "c3ludGhldGljLWZpeHR1cmU=", "Bearer synthetic-token"} {
		if !usableRoleCredentials(cred) {
			t.Errorf("valid synthetic credential format rejected: %q", cred)
		}
	}
}

func TestAnonymousReachableWithoutCredentialP0(t *testing.T) {
	m := &appModel{
		Roles:   []modelRole{{Name: "anonymous", Access: "missing"}},
		Modules: []modelModule{{Name: "public", Roles: []string{"anonymous"}}},
	}
	if !modelRoleReachable(m.Roles[0]) {
		t.Fatal("anonymous must not require a fabricated credential")
	}
	promoteBoundRoles(m, nil)
	if !modelRoleReachable(m.Roles[0]) || m.Roles[0].Credentials != "" {
		t.Fatal("anonymous normalization must not invent credentials")
	}
	for _, c := range compileTestPlan(m, budget{Workers: 1}).Cells {
		if c.Status != "pending" {
			t.Fatalf("anonymous public module should be testable: %+v", c)
		}
	}
}
