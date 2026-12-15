package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTargetTypeUsesRealTargets(t *testing.T) {
	dir := t.TempDir()
	if targetType(dir) != "directory" {
		t.Fatal("directory target was not detected")
	}
	if targetType("https://example.com") != "url" {
		t.Fatal("URL target was not detected")
	}
	if targetType("nginx:latest") != "image" {
		t.Fatal("image target was not detected")
	}
}

func TestDirectoryScanReadsActualFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "legacy.go"), []byte("RSA2048 and sha1.New are configured"), 0600); err != nil {
		t.Fatal(err)
	}
	findings, err := scanDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) < 2 {
		t.Fatalf("expected RSA and SHA1 findings, got %d", len(findings))
	}
}

func TestLiveTLSHandshakeReportsCertificateAndProtocol(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	info, findings, err := scanURL(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if info == nil || info.TLSVersion == "" {
		t.Fatal("TLS information was not returned")
	}
	if info.CertificateAlgorithm == "" {
		t.Fatal("certificate algorithm was not returned")
	}
	if len(findings) == 0 {
		t.Fatal("live classic-certificate finding was not reported")
	}
}

func TestMarkdownOutputContainsMeasuredScore(t *testing.T) {
	report := Report{
		Target:      "./service",
		Score:       85,
		Grade:       "B",
		CryptoRisks: 1,
		Findings: []Finding{{
			Severity: "high",
			ID:       "PQ-ECDSA",
			Message:  "ECDSA is classical public-key cryptography",
			Fix:      "Inventory signers",
		}},
	}
	output := markdown(report)
	if !strings.Contains(output, "Grade: **B**") || !strings.Contains(output, "PQ-ECDSA") {
		t.Fatalf("unexpected Markdown: %s", output)
	}
}

func TestFindingJSONPreservesFields(t *testing.T) {
	finding := Finding{ID: "PQ-ECDSA", Severity: "high", Category: "crypto", Message: "test", Source: "source-scan"}
	data, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["id"] != "PQ-ECDSA" || decoded["severity"] != "high" {
		t.Fatalf("unexpected finding JSON: %s", data)
	}
}

func TestPushReportPostsAssetAndCryptographicEvidence(t *testing.T) {
	var requests []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		requests = append(requests, payload)
		writer.Header().Set("Content-Type", "application/json")
		writer.WriteHeader(http.StatusCreated)
		fmt.Fprint(writer, `{}`)
	}))
	defer server.Close()

	report := Report{
		Target: "https://checkout.example.invalid",
		Type:   "url",
		TLS:    &TLSInfo{Host: "checkout.example.invalid", TLSVersion: "TLS 1.2", CertificateAlgorithm: "ECDSA"},
	}
	if err := pushReport(report, server.URL, "checkout-api", "test-key"); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 {
		t.Fatalf("expected asset and crypto posts, got %d", len(requests))
	}
}
