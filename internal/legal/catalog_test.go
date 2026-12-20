package legal

import "testing"

func TestLoadCatalogAndHashes(t *testing.T) {
	docs, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(docs) != 3 {
		t.Fatalf("want 3 documents, got %d", len(docs))
	}
	ua, err := Current(TypeUserAgreement)
	if err != nil {
		t.Fatal(err)
	}
	if ua.Version != "1.0" || !ua.RequiredAtRegistration {
		t.Fatalf("unexpected user agreement: %+v", ua)
	}
	if ua.ContentSHA256 != SHA256Hex([]byte(ua.Content)) {
		t.Fatal("catalog hash mismatch")
	}
	if _, err := CurrentBySlug("terms"); err != nil {
		t.Fatal(err)
	}
}
