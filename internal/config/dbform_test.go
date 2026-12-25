package config

import "testing"

func TestDBFormRoundTrip(t *testing.T) {
	cases := []struct {
		driver string
		dsn    string
	}{
		{"sqlite", "/var/lib/eproxy/eproxy.db"},
		{"mysql", "eproxy:p%40ss@tcp(127.0.0.1:3306)/eproxy?charset=utf8mb4&parseTime=True&loc=Local"},
		{"mysql", "ep:p@ss@tcp(10.0.0.5:3307)/epdb?charset=utf8mb4&parseTime=True&loc=Local"},
		{"postgres", "host=db.local port=5432 user=eproxy password=secret dbname=eproxy sslmode=require"},
	}
	for _, c := range cases {
		f := ParseDBForm(c.driver, c.dsn)
		if err := f.Validate(); err != nil {
			t.Fatalf("%s validate: %v (%+v)", c.driver, err, f)
		}
		out := f.DSN()
		f2 := ParseDBForm(c.driver, out)
		if f2.Host != f.Host || f2.Port != f.Port || f2.User != f.User ||
			f2.Name != f.Name || f2.Password != f.Password || f2.Path != f.Path {
			t.Errorf("%s round trip mismatch:\n first=%+v\n second=%+v\n dsn=%q", c.driver, f, f2, out)
		}
	}
}

func TestDBFormValidate(t *testing.T) {
	if err := (DBForm{Driver: "sqlite", Path: ""}).Validate(); err == nil {
		t.Error("expected empty path error")
	}
	if err := (DBForm{Driver: "mysql", Host: "h", Port: 0, User: "u", Name: "n"}).Validate(); err == nil {
		t.Error("expected bad port error")
	}
	if err := (DBForm{Driver: "postgres", Host: "h", Port: 5432, User: "", Name: "n"}).Validate(); err == nil {
		t.Error("expected missing user error")
	}
	if err := (DBForm{Driver: "postgres", Host: "h", Port: 5432, User: "u", Name: "n"}).Validate(); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}
