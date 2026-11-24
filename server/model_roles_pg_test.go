package server

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"
)

func TestModelRoleNormalizationPostgresOptional(t *testing.T) {
	if os.Getenv("MRR_AUTH_TEST_PG_DSN") == "" {
		t.Skip("requires an independent disposable PostgreSQL")
	}
	db, _ := newAuthTestPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := db.Exec(ctx, schemaSQL); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO tasks(id,title,status) VALUES('model-role-task','synthetic','running')`); err != nil {
		t.Fatal(err)
	}
	legacy := &appModel{
		Roles:   []modelRole{{Name: "admin", Access: "reachable", Credentials: "obtained at runtime"}},
		Modules: []modelModule{{Name: "admin", Roles: []string{"admin"}}},
	}
	encoded, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO app_models(task_id,model,complete) VALUES('model-role-task',$1,true)`, encoded); err != nil {
		t.Fatal(err)
	}
	s := &Server{pool: db}
	loaded := s.loadAppModel(ctx, "model-role-task")
	if loaded == nil || loaded.Roles[0].Access != "missing" {
		t.Fatal("legacy model consumed unsupported reachable status")
	}
	for _, c := range compileTestPlan(loaded, budget{Workers: 1}).Cells {
		if c.Status != "gap" {
			t.Fatal("legacy model compile must preserve credential gap")
		}
	}
	// Saving a newly supplied unsupported model must normalize before marshal.
	legacy.Roles[0].Credentials = ""
	s.saveAppModel(ctx, "model-role-task", legacy, true)
	if err := db.QueryRow(ctx, `SELECT model FROM app_models WHERE task_id='model-role-task'`).Scan(&encoded); err != nil {
		t.Fatal(err)
	}
	var persisted appModel
	if err := json.Unmarshal(encoded, &persisted); err != nil || persisted.Roles[0].Access != "missing" {
		t.Fatal("unsupported status was persisted")
	}
	promoteBoundRoles(&persisted, []wbAsset{{Kind: "credential", Value: "synthetic-admin:fixture-password", Meta: `{"role":"admin"}`}})
	s.saveAppModel(ctx, "model-role-task", &persisted, true)
	loaded = s.loadAppModel(ctx, "model-role-task")
	if loaded == nil || !modelRoleReachable(loaded.Roles[0]) {
		t.Fatal("usable bound credentials did not survive save/load")
	}
}
