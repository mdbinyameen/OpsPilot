package main

import (
	"bytes"
	"crypto/rsa"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Category string `json:"category"`
	Message  string `json:"message"`
	Target   string `json:"target,omitempty"`
	Fix      string `json:"fix,omitempty"`
	Source   string `json:"source"`
}

type TLSInfo struct {
	Host                 string `json:"host"`
	TLSVersion           string `json:"tls_version"`
	CertificateAlgorithm string `json:"certificate_algorithm"`
	CertificateKeySize   int    `json:"certificate_key_size,omitempty"`
}
type Report struct {
	Target      string    `json:"target"`
	Type        string    `json:"type"`
	Score       int       `json:"score"`
	Grade       string    `json:"grade"`
	CVEs        int       `json:"cves"`
	CryptoRisks int       `json:"crypto_risks"`
	Findings    []Finding `json:"findings"`
	TLS         *TLSInfo  `json:"tls,omitempty"`
}

var patterns = []struct {
	id, severity, category, message, fix string
	re                                   *regexp.Regexp
}{
	{"PQ-RSA2048", "high", "crypto", "RSA-2048 or smaller is a classical public-key primitive", "Inventory long-lived keys and plan migration to an approved crypto-agile or PQC trust model", regexp.MustCompile(`(?i)RSA[-_ ]?(2048|1024)|rsa\.GenerateKey\([^)]*2048`)},
	{"PQ-ECDSA", "high", "crypto", "ECDSA/P-256 is vulnerable to a sufficiently capable quantum attack", "Inventory signers and plan migration to an approved hybrid or PQC signature scheme", regexp.MustCompile(`(?i)ECDSA|ecdsa\.|P-256|secp256r1`)},
	{"PQ-SHA1", "medium", "crypto", "SHA-1 is cryptographically weak", "Replace SHA-1 with SHA-256 or a stronger approved hash", regexp.MustCompile(`(?i)SHA[-_ ]?1|sha1\.New|sha1sum`)},
	{"PQ-MD5", "medium", "crypto", "MD5 is cryptographically weak", "Replace MD5 with SHA-256 or BLAKE3 where compatible", regexp.MustCompile(`(?i)\bMD5\b|md5\.Sum|md5sum`)},
	{"PQ-TLS-LEGACY", "high", "tls", "Legacy TLS or SSL protocol configuration detected", "Require TLS 1.2 or TLS 1.3", regexp.MustCompile(`(?i)TLSv?1\.0|TLS 1\.0|SSLv3`)},
}

func targetType(target string) string {
	u, err := url.Parse(target)
	if err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		return "url"
	}
	info, err := os.Stat(target)
	if err == nil && info.IsDir() {
		return "directory"
	}
	if err == nil {
		return "file"
	}
	return "image"
}
func grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	default:
		return "F"
	}
}
func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return fmt.Sprintf("0x%x", v)
}

func scanURL(raw string) (*TLSInfo, []Finding, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 8 * time.Second}, "tcp", net.JoinHostPort(host, port), &tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err != nil {
		return nil, nil, fmt.Errorf("TLS handshake failed: %w", err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	info := &TLSInfo{Host: host, TLSVersion: versionName(state.Version)}
	findings := []Finding{}
	if len(state.VerifiedChains) == 0 {
		findings = append(findings, Finding{ID: "PQ-TLS-CERT-UNVERIFIED", Severity: "high", Category: "tls", Message: "The live certificate chain could not be verified", Target: raw, Fix: "Verify trust roots and certificate deployment through the organization PKI or managed certificate service", Source: "live-tls"})
	}
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		algorithm := cert.PublicKeyAlgorithm.String()
		keySize := 0
		if key, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			algorithm = fmt.Sprintf("RSA-%d", key.N.BitLen())
			keySize = key.N.BitLen()
		}
		info.CertificateAlgorithm = algorithm
		info.CertificateKeySize = keySize
		if strings.Contains(algorithm, "RSA") || strings.Contains(algorithm, "ECDSA") {
			findings = append(findings, Finding{ID: "PQ-TLS-CERT-CLASSIC", Severity: "high", Category: "crypto", Message: "Live certificate uses a classical public-key algorithm", Target: raw, Fix: "Inventory certificate ownership and plan migration to an approved crypto-agile or PQC trust model", Source: "live-tls"})
		}
	}
	if state.Version < tls.VersionTLS12 {
		findings = append(findings, Finding{ID: "PQ-TLS-LEGACY", Severity: "high", Category: "tls", Message: "Endpoint negotiated legacy " + info.TLSVersion, Target: raw, Fix: "Require TLS 1.2 or TLS 1.3", Source: "live-tls"})
	}
	return info, findings, nil
}

func scanDirectory(root string) ([]Finding, error) {
	findings := []Finding{}
	skipped := map[string]bool{".git": true, ".venv": true, "node_modules": true, "vendor": true, "dist": true, "build": true}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			if skipped[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil || info.Size() > 2_000_000 {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		text := string(data)
		for _, pattern := range patterns {
			if pattern.re.MatchString(text) {
				findings = append(findings, Finding{ID: pattern.id, Severity: pattern.severity, Category: pattern.category, Message: pattern.message, Target: path, Fix: pattern.fix, Source: "source-scan"})
			}
		}
		return nil
	})
	return findings, err
}

func calculate(r *Report) {
	score := 100
	for _, f := range r.Findings {
		if f.Category == "crypto" || f.Category == "tls" {
			r.CryptoRisks++
		}
		switch f.Severity {
		case "critical":
			score -= 25
		case "high":
			score -= 15
		case "medium":
			score -= 8
		case "low":
			score -= 3
		}
	}
	if score < 0 {
		score = 0
	}
	r.Score = score
	r.Grade = grade(score)
	rank := map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}
	sort.Slice(r.Findings, func(i, j int) bool { return rank[r.Findings[i].Severity] > rank[r.Findings[j].Severity] })
}

func markdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# PQCheck report: `%s`\n\n", r.Target)
	fmt.Fprintf(&b, "- Grade: **%s**\n- Score: **%d/100**\n- Crypto/TLS risks: **%d**\n- CVE findings: **%d**\n\n", r.Grade, r.Score, r.CryptoRisks, r.CVEs)
	if r.TLS != nil {
		fmt.Fprintf(&b, "## Live TLS\n\n- Version: `%s`\n- Certificate: `%s`\n\n", r.TLS.TLSVersion, r.TLS.CertificateAlgorithm)
	}
	b.WriteString("## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No obvious classic-crypto or legacy-TLS findings detected.\n")
	} else {
		for _, f := range r.Findings {
			fmt.Fprintf(&b, "- **%s** `%s`: %s\n  - Fix: %s\n", strings.ToUpper(f.Severity), f.ID, f.Message, f.Fix)
		}
	}
	return b.String()
}

func pushReport(report Report, baseURL, assetID, apiKey string) error {
	baseURL = strings.TrimRight(baseURL, "/")
	post := func(path string, payload any) error {
		body, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		request, err := http.NewRequest(http.MethodPost, baseURL+path, bytes.NewReader(body))
		if err != nil {
			return err
		}
		request.Header.Set("Content-Type", "application/json")
		if apiKey != "" {
			request.Header.Set("X-API-Key", apiKey)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return fmt.Errorf("OpsPilot returned %s", response.Status)
		}
		return nil
	}
	if assetID == "" {
		assetID = "pqcheck:" + report.Target
	}
	if err := post("/security/assets", map[string]any{
		"id":              assetID,
		"name":            report.Target,
		"kind":            report.Type,
		"environment":     "CI",
		"external_ref":    report.Target,
		"internet_facing": report.Type == "url",
	}); err != nil {
		return err
	}
	if report.TLS != nil {
		if err := post("/security/cryptography", map[string]any{
			"name":       report.Target,
			"kind":       "tls_endpoint",
			"algorithm":  report.TLS.CertificateAlgorithm,
			"key_size":   report.TLS.CertificateKeySize,
			"endpoint":   report.Target,
			"pqc_status": "inventory_needed",
			"source":     "pqcheck",
		}); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	format := "terminal"
	outputPath := ""
	pushURL := ""
	pushAssetID := ""
	pushAPIKey := ""
	target := ""
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--format":
			i++
			if i < len(args) {
				format = args[i]
			}
		case "--output":
			i++
			if i < len(args) {
				outputPath = args[i]
			}
		case "--push":
			i++
			if i < len(args) {
				pushURL = args[i]
			}
		case "--asset-id":
			i++
			if i < len(args) {
				pushAssetID = args[i]
			}
		case "--api-key":
			i++
			if i < len(args) {
				pushAPIKey = args[i]
			}
		case "-h", "--help":
			fmt.Println("pqcheck - find classic-crypto, legacy-TLS, and supply-chain risk\n\nUsage:\n  pqcheck <directory|image|https-url> [--format terminal|json|markdown] [--output file] [--push URL --asset-id ID]")
			return
		default:
			if target == "" {
				target = args[i]
			}
		}
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "Usage: pqcheck <directory|image|https-url>")
		os.Exit(2)
	}
	kind := targetType(target)
	report := Report{Target: target, Type: kind, Findings: []Finding{}}
	var err error
	switch kind {
	case "url":
		report.TLS, report.Findings, err = scanURL(target)
	case "directory", "file":
		report.Findings, err = scanDirectory(target)
	default:
		report.Findings = append(report.Findings, Finding{ID: "PQ-IMAGE-SBOM-MANUAL", Severity: "low", Category: "supply-chain", Message: "Image scanning requires Syft/Grype or Trivy evidence", Target: target, Fix: "Run Syft and Grype, or Trivy, then ingest the generated findings", Source: "pqcheck"})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	calculate(&report)
	if pushURL != "" {
		if err := pushReport(report, pushURL, pushAssetID, pushAPIKey); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if format == "json" {
		data, _ := json.MarshalIndent(report, "", "  ")
		fmt.Println(string(data))
		if outputPath != "" {
			os.WriteFile(outputPath, append(data, '\n'), 0644)
		}
	} else if format == "markdown" {
		text := markdown(report)
		fmt.Print(text)
		if outputPath != "" {
			os.WriteFile(outputPath, []byte(text), 0644)
		}
	} else {
		fmt.Printf("\nPQCheck | %s | Grade %s | Score %d/100\nCrypto/TLS risks: %d | CVE findings: %d\n", report.Target, report.Grade, report.Score, report.CryptoRisks, report.CVEs)
		for _, f := range report.Findings {
			fmt.Printf("\n[%s] %s\n  %s\n  Fix: %s\n  Evidence: %s\n", strings.ToUpper(f.Severity), f.ID, f.Message, f.Fix, f.Target)
		}
	}
}
