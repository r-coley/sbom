// fast-scan-sbom.go
//
// Fast SBOM + evidence generator for extracted rootfs images.
//
// Outputs:
//   - CycloneDX 1.5 JSON SBOM to stdout
//   - Optional evidence index JSON (file->component claims, component->files) via --evidence-out
//
// Supports:
//   - OS packages: rpm, dpkg, apk (+ Windows stub, noop)
//   - OS verification (optional):
//       * rpm: rpm -Vf <file>
//       * dpkg: dpkg --verify <pkg> (cached per pkg)
//       * apk:  apk verify <pkg> (cached per pkg)
//   - OS evidence:
//       * dpkg/apk: full owner maps from their DBs
//       * rpm: scanned-only by default; optional full mode via rpm -ql for every package (--rpm-evidence full)
//   - npm: package-lock v2/v3 exact dependency graph (instance-unique bom-ref using packagesKey)
//   - pip: dist-info METADATA dependencies + PEP610 direct_url.json provenance
//   - pip RECORD: file-level evidence claims (path + record hash)
//
// Build:
//   go build -o fast-scan-sbom fast-scan-sbom.go
//
// Examples:
//   ./fast-scan-sbom --root /path/to/rootfs --evidence-out evidence.json > bom.json
//   ./fast-scan-sbom --root /path/to/rootfs --rpm-evidence full --evidence-out evidence.json > bom.json
//
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
	"sync"
	"debug/buildinfo"
)

const toolVendor = "your-org"
const toolName = "fast-scan-sbom"
const toolVersion = "0.2"

func main() {
	var (
		root          = flag.String("root", "/", "Root filesystem to scan (extracted rootfs or /).")
		dirs          = flag.String("dirs", "/usr/local,/opt,/app", "Comma-separated directories to scan under root.")
		baselineList  = flag.String("baseline", "/bin/sh,/usr/bin/bash,/usr/bin/coreutils", "Comma-separated baseline files for mtime baseline heuristic.")
		format        = flag.String("format", "cyclonedx", "Output format: cyclonedx|report")
		verify        = flag.Bool("verify", true, "Verify OS-owned files if provider supports it.")
		hashLookup    = flag.Bool("hashlookup", false, "Query CIRCL Hashlookup for candidate hashes (only for unowned or modified files).")
		hashLookupURL = flag.String("hashlookup-url", "https://hashlookup.circl.lu/lookup/sha256/", "Base URL for hash lookup; sha256 appended.")
		timeout       = flag.Duration("timeout", 120*time.Second, "Timeout for external commands/HTTP.")
		evidenceOut   = flag.String("evidence-out", "", "Optional path to write evidence index JSON.")
		rpmEvidence   = flag.String("rpm-evidence", "scanned", "RPM evidence mode: scanned|full (full runs rpm -ql for all packages).")
		coverage      = flag.Bool("coverage", true, "Print full attribution (coverage) breakdown to stderr.")
		npmEvidence   = flag.String("npm-evidence", "auto", "npm evidence mode: auto|none|files. auto=files when --evidence-out is set.")
		npmMaxPerPkg  = flag.Int("npm-max-files-per-pkg", 2000, "Max files to claim per npm package when npm evidence is enabled.")
		npmMaxTotal   = flag.Int("npm-max-total-files", 200000, "Global cap on total npm file claims (safety for huge trees).")
		macEvidence   = flag.String("mac-evidence", "auto", "macOS evidence mode (darwin only): auto|none|full. auto=full when --evidence-out is set.")
		macMaxPkgs    = flag.Int("mac-max-pkgs", 4000, "Safety cap: max macOS packages/receipts to enumerate for ownership.")
		listUnclaimedExecs = flag.Bool("list-unclaimed-execs", false, "List unclaimed executables (prints to stderr so stdout SBOM stays clean).")
		listUnclaimedExecsOut = flag.String("list-unclaimed-execs-out", "", "Optional path to write unclaimed executables list (one per line).")
		unclaimedExecsDetails = flag.Bool("unclaimed-execs-details", false, "Print details for unclaimed executables (hash, type, size, mtime, shebang, go buildinfo).")
		unclaimedExecsJSON = flag.String("unclaimed-execs-json", "", "Optional path to write unclaimed executables details as JSON.")
		compareEvidencePath = flag.String("compare-evidence", "", "Optional: path to previous evidence.json to diff against current evidence (requires --evidence-out).")
		compareOut = flag.String("compare-out", "", "Optional path to write evidence diff JSON.")
	)
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	scanDirs := splitCSV(*dirs)
	baseline := estimateBaseline(*root, splitCSV(*baselineList))
	fmt.Fprintf(os.Stderr, "Baseline mtime ~ %s\n", baseline.UTC().Format(time.RFC3339))

	macMode := strings.ToLower(strings.TrimSpace(*macEvidence))
	if macMode == "auto" {
		if *evidenceOut != "" {
			macMode = "full"
		} else {
			macMode = "none"
		}
	}
	provider := chooseProvider(ctx, *root, *verify, macMode, *macMaxPkgs)
	fmt.Fprintf(os.Stderr, "Provider: %s (host=%s)\n", provider.Name(), runtime.GOOS)

	owned, err := provider.OwnedPaths(ctx, *root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: failed to get owned paths: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "Owned paths loaded: %d\n", len(owned))

	osComps, err := provider.ListComponents(ctx, *root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARN: provider list components failed: %v\n", err)
		osComps = nil
	}

	pkgNameToRef := map[string]string{}
	for _, oc := range osComps {
		pkgNameToRef[oc.Name] = bomRefFor(oc.PURL, "")
	}

	var ev *EvidenceIndex
	if *evidenceOut != "" {
		ev = NewEvidenceIndex(*root)
	}

	addOSEvidence(ctx, *root, provider, osComps, ev, *rpmEvidence)

	// Scan "interesting" binaries/artifacts (also adds scanned-only OS claims into evidence).
	cands := scanCandidates(ctx, *root, scanDirs, owned, provider, baseline, *hashLookup, *hashLookupURL, ev, pkgNameToRef)

	// npm lockfiles -> components + dependency graph
	npmComps, npmDeps := collectNpm(*root, scanDirs)

	// pip dist-info -> components + dependency graph (+ RECORD claims into evidence)
	pipComps, pipDeps := pipFromDistInfo(*root, []string{"/usr", "/usr/local", "/opt", "/app"}, ev)

	// npm node_modules evidence (optional): add components + per-file claims
	mode := strings.ToLower(strings.TrimSpace(*npmEvidence))
	if mode == "auto" {
		if *evidenceOut != "" {
			mode = "files"
		} else {
			mode = "none"
		}
	}
	var npmEvComps []CdxComponent
	var npmEvDeps []CdxDependency
	if mode == "files" {
		npmEvComps, npmEvDeps = npmNodeModulesEvidence(*root, scanDirs, ev, *npmMaxPerPkg, *npmMaxTotal)
	}

	// Coverage summary: full attribution breakdown for regular files in scanDirs.
	if *coverage {
		emitAttributionBreakdown(*root, scanDirs, owned, ev, provider, cands)
	}
	if *listUnclaimedExecs {
		paths := listUnclaimedExecutables(*root, scanDirs, owned, ev)
		writeUnclaimedExecs(*listUnclaimedExecsOut, paths)
	}
	if *unclaimedExecsDetails || *unclaimedExecsJSON != "" {
		paths := listUnclaimedExecutables(*root, scanDirs, owned, ev)
		dets := unclaimedExecDetails(*root, paths, *hashLookup, *hashLookupURL)
		if *unclaimedExecsDetails {
			printUnclaimedExecDetails(dets)
		}
		if *unclaimedExecsJSON != "" {
			writeJSONFile(*unclaimedExecsJSON, dets)
		}
	}

	if *compareEvidencePath != "" {
		if ev == nil || *evidenceOut == "" {
			fmt.Fprintf(os.Stderr, "WARN: --compare-evidence requires --evidence-out (evidence enabled)\n")
		} else {
			diff, err := diffEvidence(*compareEvidencePath, ev)
			if err != nil {
				fmt.Fprintf(os.Stderr, "WARN: evidence diff failed: %v\n", err)
			} else {
				printEvidenceDiffSummary(diff)
				if *compareOut != "" {
					writeJSONFile(*compareOut, diff)
				}
			}
		}
	}

	switch strings.ToLower(*format) {
	case "report":
		emitReport(*root, scanDirs, baseline, provider, cands, npmComps, npmEvComps, npmEvDeps, pipComps)
	default:
		emitCycloneDX(ctx, *root, scanDirs, baseline, provider, osComps, cands, append(npmComps, npmEvComps...), pipComps, dedupDeps(append(append(npmDeps, npmEvDeps...), pipDeps...)), ev, *evidenceOut)
	}
}

/* ============================= Models ============================= */

type Candidate struct {
	Path         string      `json:"path"`
	RelPath      string      `json:"relPath"`
	Mode         os.FileMode `json:"mode"`
	Size         int64       `json:"size"`
	MTime        time.Time   `json:"mtime"`
	Type         string      `json:"type"`
	OSOwned      bool        `json:"osOwned"`
	OSPackage    string      `json:"osPackage,omitempty"`
	OSVerifyOK   bool        `json:"osVerifyOK"`
	OSVerifyOut  string      `json:"osVerifyOut,omitempty"`
	SHA256       string      `json:"sha256,omitempty"`
	HighPriority bool        `json:"highPriority"`
	HashLookup   *HashLookup `json:"hashLookup,omitempty"`
}

type HashLookup struct {
	Found   bool            `json:"found"`
	Sources []string        `json:"sources,omitempty"`
	Raw     json.RawMessage `json:"raw,omitempty"`
}

/* ============================= Evidence Index ============================= */

type EvidenceIndex struct {
	GeneratedAt string                         `json:"generatedAt"`
	Root        string                         `json:"root"`
	Components  map[string][]EvidenceFileEntry `json:"components"`
	Files       map[string][]string            `json:"files"`
}

type EvidenceFileEntry struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256,omitempty"`
	RecordHash string `json:"recordHash,omitempty"`
	RecordAlg  string `json:"recordAlg,omitempty"`
}


type EvidenceDiff struct {
	OldGeneratedAt string `json:"oldGeneratedAt,omitempty"`
	NewGeneratedAt string `json:"newGeneratedAt,omitempty"`

	AddedComponents   []string `json:"addedComponents,omitempty"`
	RemovedComponents []string `json:"removedComponents,omitempty"`

	AddedFiles   []string `json:"addedFiles,omitempty"`
	RemovedFiles []string `json:"removedFiles,omitempty"`
}

func diffEvidence(oldPath string, current *EvidenceIndex) (*EvidenceDiff, error) {
	b, err := os.ReadFile(oldPath)
	if err != nil {
		return nil, err
	}
	var old EvidenceIndex
	if err := json.Unmarshal(b, &old); err != nil {
		return nil, err
	}
	d := &EvidenceDiff{
		OldGeneratedAt: old.GeneratedAt,
		NewGeneratedAt: current.GeneratedAt,
	}

	oldComps := map[string]bool{}
	newComps := map[string]bool{}
	for c := range old.Components {
		oldComps[c] = true
	}
	for c := range current.Components {
		newComps[c] = true
	}
	for c := range newComps {
		if !oldComps[c] {
			d.AddedComponents = append(d.AddedComponents, c)
		}
	}
	for c := range oldComps {
		if !newComps[c] {
			d.RemovedComponents = append(d.RemovedComponents, c)
		}
	}
	sort.Strings(d.AddedComponents)
	sort.Strings(d.RemovedComponents)

	oldFiles := map[string]bool{}
	newFiles := map[string]bool{}
	for f := range old.Files {
		oldFiles[f] = true
	}
	for f := range current.Files {
		newFiles[f] = true
	}
	for f := range newFiles {
		if !oldFiles[f] {
			d.AddedFiles = append(d.AddedFiles, f)
		}
	}
	for f := range oldFiles {
		if !newFiles[f] {
			d.RemovedFiles = append(d.RemovedFiles, f)
		}
	}
	sort.Strings(d.AddedFiles)
	sort.Strings(d.RemovedFiles)

	return d, nil
}

func printEvidenceDiffSummary(d *EvidenceDiff) {
	if d == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "\n=== Evidence diff summary ===\n")
	fmt.Fprintf(os.Stderr, "Old generated: %s\n", d.OldGeneratedAt)
	fmt.Fprintf(os.Stderr, "New generated: %s\n", d.NewGeneratedAt)
	fmt.Fprintf(os.Stderr, "Added components:   %d\n", len(d.AddedComponents))
	fmt.Fprintf(os.Stderr, "Removed components: %d\n", len(d.RemovedComponents))
	fmt.Fprintf(os.Stderr, "Added files:        %d\n", len(d.AddedFiles))
	fmt.Fprintf(os.Stderr, "Removed files:      %d\n", len(d.RemovedFiles))
	fmt.Fprintf(os.Stderr, "============================\n\n")
}
func NewEvidenceIndex(root string) *EvidenceIndex {
	return &EvidenceIndex{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
		Root:        root,
		Components:  map[string][]EvidenceFileEntry{},
		Files:       map[string][]string{},
	}
}

func (e *EvidenceIndex) AddClaim(componentRef string, f EvidenceFileEntry) {
	if e == nil || componentRef == "" || f.Path == "" {
		return
	}
	e.Components[componentRef] = append(e.Components[componentRef], f)
	e.Files[f.Path] = appendUnique(e.Files[f.Path], componentRef)
}

func appendUnique(in []string, s string) []string {
	for _, x := range in {
		if x == s {
			return in
		}
	}
	return append(in, s)
}

func writeEvidenceJSON(path string, ev *EvidenceIndex) error {
	if path == "" || ev == nil {
		return nil
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(ev); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func writeJSONFile(path string, v any) {
	if path == "" {
		return
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARN: failed to write %s: %v\n", path, err)
		return
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		fmt.Fprintf(os.Stderr, "WARN: failed to encode %s: %v\n", path, err)
		return
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		fmt.Fprintf(os.Stderr, "WARN: failed to close %s: %v\n", path, err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: failed to rename %s: %v\n", path, err)
		_ = os.Remove(tmp)
	}
}


/* ============================= CycloneDX 1.5 ============================= */

type CdxBOM struct {
	BomFormat    string          `json:"bomFormat"`
	SpecVersion  string          `json:"specVersion"`
	SerialNumber string          `json:"serialNumber,omitempty"`
	Version      int             `json:"version"`
	Metadata     *CdxMetadata    `json:"metadata,omitempty"`
	Components   []CdxComponent  `json:"components,omitempty"`
	Dependencies []CdxDependency `json:"dependencies,omitempty"`
}

type CdxMetadata struct {
	Timestamp string        `json:"timestamp,omitempty"`
	Tools     []CdxTool     `json:"tools,omitempty"`
	Component *CdxComponent `json:"component,omitempty"`
}

type CdxTool struct {
	Vendor  string `json:"vendor,omitempty"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

type CdxComponent struct {
	BomRef     string        `json:"bom-ref,omitempty"`
	Type       string        `json:"type"`
	Name       string        `json:"name"`
	Version    string        `json:"version,omitempty"`
	PURL       string        `json:"purl,omitempty"`
	Hashes     []CdxHash     `json:"hashes,omitempty"`
	Properties []CdxProperty `json:"properties,omitempty"`
}

type CdxHash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}

type CdxProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type CdxDependency struct {
	Ref          string   `json:"ref"`
	Dependencies []string `json:"dependsOn,omitempty"`
}

/* ============================= OS Providers ============================= */

type OSComponent struct {
	Name    string
	Version string
	PURL    string
	Meta    map[string]string
}

type OSPackageProvider interface {
	Name() string
	Detect(ctx context.Context, root string) bool
	ListComponents(ctx context.Context, root string) ([]OSComponent, error)
	OwnedPaths(ctx context.Context, root string) (map[string]bool, error)
	OwnerOf(ctx context.Context, root, relPath string) (string, error)
	VerifyFile(ctx context.Context, root, relPath string) (bool, string)
}

type OSEvidenceProvider interface {
	PathOwners(ctx context.Context, root string) (map[string]string, error)
}

func chooseProvider(ctx context.Context, root string, verify bool, macEvidenceMode string, macMaxPkgs int) OSPackageProvider {
	providers := []OSPackageProvider{
		&WindowsStubProvider{},
		&MacAggregateProvider{verify: verify, evidenceMode: macEvidenceMode, maxPkgs: macMaxPkgs},
		&RPMProvider{verify: verify},
		&DPKGProvider{verify: verify},
		&APKProvider{verify: verify},
		&NoopProvider{},
	}
	for _, p := range providers {
		if p.Detect(ctx, root) {
			return p
		}
	}
	return &NoopProvider{}
}

/* ----------------------------- RPM Provider ----------------------------- */

type RPMProvider struct{ verify bool }

func (p *RPMProvider) Name() string { return "rpm" }

func (p *RPMProvider) Detect(ctx context.Context, root string) bool {
	if _, err := exec.LookPath("rpm"); err != nil {
		return false
	}
	candidates := []string{
		"/var/lib/rpm/Packages",
		"/var/lib/rpm/rpmdb.sqlite",
		"/usr/lib/sysimage/rpm/Packages",
		"/usr/lib/sysimage/rpm/rpmdb.sqlite",
	}
	for _, c := range candidates {
		if _, err := os.Stat(joinRoot(root, c)); err == nil {
			return true
		}
	}
	return false
}

func (p *RPMProvider) ListComponents(ctx context.Context, root string) ([]OSComponent, error) {
	query := "%{NAME}|%{EPOCH}|%{VERSION}|%{RELEASE}|%{ARCH}|%{VENDOR}\n"
	args := []string{}
	if root != "/" {
		args = append(args, "--root", root)
	}
	args = append(args, "-qa", "--qf", query)
	out, err := runCmd(ctx, "rpm", args...)
	if err != nil {
		return nil, err
	}
	var comps []OSComponent
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		fields := strings.Split(sc.Text(), "|")
		if len(fields) != 6 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		epoch := strings.TrimSpace(fields[1])
		version := strings.TrimSpace(fields[2])
		release := strings.TrimSpace(fields[3])
		arch := strings.TrimSpace(fields[4])
		vendor := strings.TrimSpace(fields[5])
		if name == "" || version == "" || release == "" {
			continue
		}
		if epoch == "(none)" || epoch == "0" {
			epoch = ""
		}
		namespace := normalizeRPMVendor(vendor)
		ver := version + "-" + release
		if epoch != "" {
			ver = epoch + ":" + ver
		}
		purl := fmt.Sprintf("pkg:rpm/%s/%s@%s?arch=%s", namespace, name, ver, arch)
		meta := map[string]string{"rpm:arch": arch, "rpm:vendor": vendor}
		if epoch != "" {
			meta["rpm:epoch"] = epoch
		}
		comps = append(comps, OSComponent{Name: name, Version: version + "-" + release, PURL: purl, Meta: meta})
	}
	return comps, nil
}

func (p *RPMProvider) OwnedPaths(ctx context.Context, root string) (map[string]bool, error) {
	args := []string{}
	if root != "/" {
		args = append(args, "--root", root)
	}
	args = append(args, "-qla")
	out, err := runCmd(ctx, "rpm", args...)
	if err != nil {
		return nil, err
	}
	m := make(map[string]bool, 1<<20)
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		pp := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(pp, "/") {
			m[pp] = true
		}
	}
	return m, nil
}

func (p *RPMProvider) OwnerOf(ctx context.Context, root, relPath string) (string, error) {
	args := []string{}
	if root != "/" {
		args = append(args, "--root", root)
	}
	args = append(args, "-qf", relPath)
	out, err := runCmdAllowNonZero(ctx, "rpm", args...)
	if err != nil && len(out) == 0 {
		return "", err
	}
	s := strings.TrimSpace(string(out))
	if strings.Contains(s, "is not owned") || strings.Contains(s, "not owned") {
		return "", nil
	}
	lines := strings.Split(s, "\n")
	return strings.TrimSpace(lines[0]), nil
}

func (p *RPMProvider) VerifyFile(ctx context.Context, root, relPath string) (bool, string) {
	if !p.verify {
		return true, ""
	}
	args := []string{}
	if root != "/" {
		args = append(args, "--root", root)
	}
	args = append(args, "-Vf", relPath)
	out, err := runCmdAllowNonZero(ctx, "rpm", args...)
	if err != nil && len(out) == 0 {
		return false, err.Error()
	}
	s := strings.TrimSpace(string(out))
	if s == "" {
		return true, ""
	}
	return false, s
}

func normalizeRPMVendor(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.Contains(v, "red hat"):
		return "redhat"
	case strings.Contains(v, "centos"):
		return "centos"
	case strings.Contains(v, "fedora"):
		return "fedora"
	case strings.Contains(v, "suse"):
		return "suse"
	default:
		return "unknown"
	}
}

/* ----------------------------- DPKG Provider ----------------------------- */

type DPKGProvider struct {
	verify bool

	loaded      bool
	distroID    string
	pkgs        []OSComponent
	owned       map[string]bool
	ownerByPath map[string]string

	verifyByPkg map[string]map[string]string
	verifyErr   map[string]string
}

func (p *DPKGProvider) Name() string { return "dpkg" }

func (p *DPKGProvider) Detect(ctx context.Context, root string) bool {
	_, err := os.Stat(joinRoot(root, "/var/lib/dpkg/status"))
	return err == nil
}

func (p *DPKGProvider) ensureLoaded(root string) error {
	if p.loaded {
		return nil
	}
	p.distroID = detectOsReleaseID(root)
	pkgs, err := parseDpkgStatus(joinRoot(root, "/var/lib/dpkg/status"), p.distroID)
	if err != nil {
		return err
	}
	owned, owners, err := parseDpkgInfoLists(joinRoot(root, "/var/lib/dpkg/info"))
	if err != nil {
		return err
	}
	p.pkgs = pkgs
	p.owned = owned
	p.ownerByPath = owners
	p.verifyByPkg = map[string]map[string]string{}
	p.verifyErr = map[string]string{}
	p.loaded = true
	return nil
}

func (p *DPKGProvider) ListComponents(ctx context.Context, root string) ([]OSComponent, error) {
	if err := p.ensureLoaded(root); err != nil {
		return nil, err
	}
	return p.pkgs, nil
}

func (p *DPKGProvider) OwnedPaths(ctx context.Context, root string) (map[string]bool, error) {
	if err := p.ensureLoaded(root); err != nil {
		return nil, err
	}
	return p.owned, nil
}

func (p *DPKGProvider) OwnerOf(ctx context.Context, root, relPath string) (string, error) {
	if err := p.ensureLoaded(root); err != nil {
		return "", err
	}
	return p.ownerByPath[relPath], nil
}

func (p *DPKGProvider) PathOwners(ctx context.Context, root string) (map[string]string, error) {
	if err := p.ensureLoaded(root); err != nil {
		return nil, err
	}
	return p.ownerByPath, nil
}

func (p *DPKGProvider) VerifyFile(ctx context.Context, root, relPath string) (bool, string) {
	if !p.verify {
		return true, ""
	}
	if err := p.ensureLoaded(root); err != nil {
		return false, err.Error()
	}
	pkg := p.ownerByPath[relPath]
	if pkg == "" {
		return true, ""
	}
	if _, ok := p.verifyByPkg[pkg]; !ok && p.verifyErr[pkg] == "" {
		m, e := dpkgVerifyPackage(ctx, root, pkg)
		if e != nil {
			p.verifyErr[pkg] = e.Error()
		} else {
			p.verifyByPkg[pkg] = m
		}
	}
	if p.verifyErr[pkg] != "" {
		return false, p.verifyErr[pkg]
	}
	if line, bad := p.verifyByPkg[pkg][relPath]; bad {
		return false, line
	}
	return true, ""
}

func dpkgNormalizeOwnerName(owner string) string {
	if i := strings.Index(owner, ":"); i > 0 {
		return owner[:i]
	}
	return owner
}

func dpkgVerifyPackage(ctx context.Context, root, pkg string) (map[string]string, error) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		return nil, fmt.Errorf("dpkg not found on host")
	}
	admindir := joinRoot(root, "/var/lib/dpkg")
	args := []string{"--root", root, "--admindir", admindir, "--verify", pkg}
	out, err := runCmdAllowNonZero(ctx, "dpkg", args...)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		path := fields[len(fields)-1]
		if strings.HasPrefix(path, "/") {
			m[path] = line
		}
	}
	return m, nil
}

func parseDpkgStatus(statusPath, distroID string) ([]OSComponent, error) {
	b, err := os.ReadFile(statusPath)
	if err != nil {
		return nil, err
	}
	var comps []OSComponent
	blocks := strings.Split(string(b), "\n\n")
	for _, blk := range blocks {
		blk = strings.TrimSpace(blk)
		if blk == "" {
			continue
		}
		var pkg, ver, arch, status string
		for _, line := range strings.Split(blk, "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "Package: "):
				pkg = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
			case strings.HasPrefix(line, "Version: "):
				ver = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
			case strings.HasPrefix(line, "Architecture: "):
				arch = strings.TrimSpace(strings.TrimPrefix(line, "Architecture: "))
			case strings.HasPrefix(line, "Status: "):
				status = strings.TrimSpace(strings.TrimPrefix(line, "Status: "))
			}
		}
		if !strings.Contains(status, "installed") {
			continue
		}
		if pkg == "" || ver == "" {
			continue
		}
		purl := "pkg:deb/" + pkg + "@" + ver
		q := []string{}
		if arch != "" {
			q = append(q, "arch="+urlQueryEscapeLite(arch))
		}
		if distroID != "" {
			q = append(q, "distro="+urlQueryEscapeLite(distroID))
		}
		if len(q) > 0 {
			purl += "?" + strings.Join(q, "&")
		}
		comps = append(comps, OSComponent{
			Name:    pkg,
			Version: ver,
			PURL:    purl,
			Meta: map[string]string{
				"deb:arch":   arch,
				"deb:distro": distroID,
			},
		})
	}
	return comps, nil
}

func parseDpkgInfoLists(infoDir string) (owned map[string]bool, ownerByPath map[string]string, err error) {
	owned = map[string]bool{}
	ownerByPath = map[string]string{}
	entries, err := os.ReadDir(infoDir)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".list") {
			continue
		}
		pkg := strings.TrimSuffix(e.Name(), ".list")
		listPath := filepath.Join(infoDir, e.Name())
		b, err := os.ReadFile(listPath)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			p := strings.TrimSpace(sc.Text())
			if p == "" || !strings.HasPrefix(p, "/") {
				continue
			}
			owned[p] = true
			if _, ok := ownerByPath[p]; !ok {
				ownerByPath[p] = pkg
			}
		}
	}
	return owned, ownerByPath, nil
}

/* ----------------------------- APK Provider ----------------------------- */

type APKProvider struct {
	verify bool

	loaded      bool
	distroID    string
	pkgs        []OSComponent
	owned       map[string]bool
	ownerByPath map[string]string

	verifyByPkg map[string][]string
	verifyErr   map[string]string
}

func (p *APKProvider) Name() string { return "apk" }

func (p *APKProvider) Detect(ctx context.Context, root string) bool {
	_, err := os.Stat(joinRoot(root, "/lib/apk/db/installed"))
	return err == nil
}

func (p *APKProvider) ensureLoaded(root string) error {
	if p.loaded {
		return nil
	}
	p.distroID = detectOsReleaseID(root)
	dbPath := joinRoot(root, "/lib/apk/db/installed")
	pkgs, owned, owners, err := parseApkInstalled(dbPath, p.distroID)
	if err != nil {
		return err
	}
	p.pkgs = pkgs
	p.owned = owned
	p.ownerByPath = owners
	p.verifyByPkg = map[string][]string{}
	p.verifyErr = map[string]string{}
	p.loaded = true
	return nil
}

func (p *APKProvider) ListComponents(ctx context.Context, root string) ([]OSComponent, error) {
	if err := p.ensureLoaded(root); err != nil {
		return nil, err
	}
	return p.pkgs, nil
}

func (p *APKProvider) OwnedPaths(ctx context.Context, root string) (map[string]bool, error) {
	if err := p.ensureLoaded(root); err != nil {
		return nil, err
	}
	return p.owned, nil
}

func (p *APKProvider) OwnerOf(ctx context.Context, root, relPath string) (string, error) {
	if err := p.ensureLoaded(root); err != nil {
		return "", err
	}
	return p.ownerByPath[relPath], nil
}

func (p *APKProvider) PathOwners(ctx context.Context, root string) (map[string]string, error) {
	if err := p.ensureLoaded(root); err != nil {
		return nil, err
	}
	return p.ownerByPath, nil
}

func (p *APKProvider) VerifyFile(ctx context.Context, root, relPath string) (bool, string) {
	if !p.verify {
		return true, ""
	}
	if err := p.ensureLoaded(root); err != nil {
		return false, err.Error()
	}
	pkg := p.ownerByPath[relPath]
	if pkg == "" {
		return true, ""
	}
	if _, ok := p.verifyByPkg[pkg]; !ok && p.verifyErr[pkg] == "" {
		lines, e := apkVerifyPackage(ctx, root, pkg)
		if e != nil {
			p.verifyErr[pkg] = e.Error()
		} else {
			p.verifyByPkg[pkg] = lines
		}
	}
	if p.verifyErr[pkg] != "" {
		return false, p.verifyErr[pkg]
	}
	for _, line := range p.verifyByPkg[pkg] {
		if strings.Contains(line, relPath) {
			return false, line
		}
	}
	return true, ""
}

func apkVerifyPackage(ctx context.Context, root, pkg string) ([]string, error) {
	if _, err := exec.LookPath("apk"); err != nil {
		return nil, fmt.Errorf("apk not found on host")
	}
	args := []string{"--root", root, "verify", pkg}
	out, err := runCmdAllowNonZero(ctx, "apk", args...)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if s != "" {
			lines = append(lines, s)
		}
	}
	return lines, nil
}

func parseApkInstalled(dbPath, distroID string) (pkgs []OSComponent, owned map[string]bool, ownerByPath map[string]string, err error) {
	b, err := os.ReadFile(dbPath)
	if err != nil {
		return nil, nil, nil, err
	}
	owned = map[string]bool{}
	ownerByPath = map[string]string{}
	var curName, curVer, curArch string
	curDir := ""
	flush := func() {
		if curName == "" || curVer == "" {
			return
		}
		purl := "pkg:apk/" + curName + "@" + curVer
		q := []string{}
		if curArch != "" {
			q = append(q, "arch="+urlQueryEscapeLite(curArch))
		}
		if distroID != "" {
			q = append(q, "distro="+urlQueryEscapeLite(distroID))
		}
		if len(q) > 0 {
			purl += "?" + strings.Join(q, "&")
		}
		pkgs = append(pkgs, OSComponent{
			Name:    curName,
			Version: curVer,
			PURL:    purl,
			Meta: map[string]string{
				"apk:arch":   curArch,
				"apk:distro": distroID,
			},
		})
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			flush()
			curName, curVer, curArch, curDir = "", "", "", ""
			continue
		}
		switch {
		case strings.HasPrefix(line, "P:"):
			if curName != "" {
				flush()
				curVer, curArch, curDir = "", "", ""
			}
			curName = strings.TrimSpace(strings.TrimPrefix(line, "P:"))
		case strings.HasPrefix(line, "V:"):
			curVer = strings.TrimSpace(strings.TrimPrefix(line, "V:"))
		case strings.HasPrefix(line, "A:"):
			curArch = strings.TrimSpace(strings.TrimPrefix(line, "A:"))
		case strings.HasPrefix(line, "F:"):
			curDir = strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "F:")), "/")
		case strings.HasPrefix(line, "R:"):
			f := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "R:")), "/")
			if f == "" {
				continue
			}
			full := "/" + f
			if curDir != "" {
				full = "/" + curDir + "/" + f
			}
			owned[full] = true
			if curName != "" {
				if _, ok := ownerByPath[full]; !ok {
					ownerByPath[full] = curName
				}
			}
		}
	}
	flush()
	return pkgs, owned, ownerByPath, nil
}


/* ============================= macOS Providers (brew, macports, pkgutil) ============================= */

// Note: these providers are intended for scanning a macOS host filesystem (root == "/").
// They rely on host tools: brew, port, pkgutil. For an offline macOS rootfs image, these
// tools typically cannot query another root without additional plumbing.
// We keep them enabled only when root == "/" for correctness.

type MacAggregateProvider struct {
	verify       bool
	evidenceMode string // none|full
	maxPkgs      int

	loaded      bool
	components  []OSComponent
	owned       map[string]bool
	ownerByPath map[string]string

	// precedence by path prefix; if multiple claim, prefer brew>macports>pkgutil by default.
}

func (p *MacAggregateProvider) Name() string { return "macos" }

func (p *MacAggregateProvider) Detect(ctx context.Context, root string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if root != "/" {
		return false
	}
	// Detect if any of the tools exist.
	if _, err := exec.LookPath("brew"); err == nil {
		return true
	}
	if _, err := exec.LookPath("port"); err == nil {
		return true
	}
	if _, err := exec.LookPath("pkgutil"); err == nil {
		return true
	}
	return false
}

func (p *MacAggregateProvider) ensureLoaded(ctx context.Context, root string) error {
	if p.loaded {
		return nil
	}
	p.owned = map[string]bool{}
	p.ownerByPath = map[string]string{}

	// Always attempt all three, but only build owners map in "full" evidence mode.
	var comps []OSComponent

	// Brew
	if _, err := exec.LookPath("brew"); err == nil {
		bc, owners, err := brewInventory(ctx, p.evidenceMode == "full", p.maxPkgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN: brew inventory: %v\n", err)
		} else {
			comps = append(comps, bc...)
			for path, owner := range owners {
				if _, ok := p.ownerByPath[path]; !ok {
					p.ownerByPath[path] = owner
					p.owned[path] = true
				}
			}
		}
	}

	// MacPorts
	if _, err := exec.LookPath("port"); err == nil {
		mc, owners, err := macportsInventory(ctx, p.evidenceMode == "full", p.maxPkgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN: macports inventory: %v\n", err)
		} else {
			comps = append(comps, mc...)
			for path, owner := range owners {
				if _, ok := p.ownerByPath[path]; !ok {
					p.ownerByPath[path] = owner
					p.owned[path] = true
				}
			}
		}
	}

	// pkgutil receipts (system and installer packages)
	if _, err := exec.LookPath("pkgutil"); err == nil {
		pc, owners, err := pkgutilInventory(ctx, p.evidenceMode == "full", p.maxPkgs)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN: pkgutil inventory: %v\n", err)
		} else {
			comps = append(comps, pc...)
			for path, owner := range owners {
				// lowest precedence: only set if not claimed yet
				if _, ok := p.ownerByPath[path]; !ok {
					p.ownerByPath[path] = owner
					p.owned[path] = true
				}
			}
		}
	}

	p.components = comps
	p.loaded = true
	return nil
}

func (p *MacAggregateProvider) ListComponents(ctx context.Context, root string) ([]OSComponent, error) {
	if err := p.ensureLoaded(ctx, root); err != nil {
		return nil, err
	}
	return p.components, nil
}

func (p *MacAggregateProvider) OwnedPaths(ctx context.Context, root string) (map[string]bool, error) {
	if err := p.ensureLoaded(ctx, root); err != nil {
		return nil, err
	}
	return p.owned, nil
}

func (p *MacAggregateProvider) OwnerOf(ctx context.Context, root, relPath string) (string, error) {
	if err := p.ensureLoaded(ctx, root); err != nil {
		return "", err
	}
	return p.ownerByPath[relPath], nil
}

func (p *MacAggregateProvider) VerifyFile(ctx context.Context, root, relPath string) (bool, string) {
	// We don't currently have a stable/cheap verification primitive for brew/macports/pkgutil.
	// We treat attribution as evidence-based, not integrity-based, on macOS for now.
	return true, ""
}

func (p *MacAggregateProvider) PathOwners(ctx context.Context, root string) (map[string]string, error) {
	if err := p.ensureLoaded(ctx, root); err != nil {
		return nil, err
	}
	return p.ownerByPath, nil
}

/* ----------------------------- Homebrew ----------------------------- */

type brewInfoV2 struct {
	Formulae []struct {
		Name      string `json:"name"`
		FullName  string `json:"full_name"`
		Installed []struct {
			Version string `json:"version"`
		} `json:"installed"`
	} `json:"formulae"`
	Casks []struct {
		Token   string `json:"token"`
		Version string `json:"version"`
	} `json:"casks"`
}

func brewInventory(ctx context.Context, includeOwners bool, maxPkgs int) ([]OSComponent, map[string]string, error) {
	// Components from brew info --json=v2 --installed
	cmd := exec.CommandContext(ctx, "brew", "info", "--json=v2", "--installed")
cmd.Env = append(os.Environ(),
	"HOMEBREW_NO_ANALYTICS=1",
	"HOMEBREW_NO_AUTO_UPDATE=1",
	"HOMEBREW_NO_ENV_HINTS=1",
)
var stdout, stderr bytes.Buffer
cmd.Stdout = &stdout
cmd.Stderr = &stderr
err := cmd.Run()
out := stdout.Bytes()
out = stripToLikelyJSON(out)
// If brew printed only to stderr (rare), attempt to strip stderr as a fallback.
if len(out) == 0 {
	out = stripToLikelyJSON(stderr.Bytes())
}
if err != nil && len(out) == 0 {
	return nil, nil, fmt.Errorf("brew info failed: %v; stderr=%s", err, strings.TrimSpace(stderr.String()))
}

	if err != nil {
		return nil, nil, err
	}
	var info brewInfoV2
	if err := json.Unmarshal(out, &info); err != nil {
		return nil, nil, err
	}
	var comps []OSComponent
	for _, f := range info.Formulae {
		name := f.Name
		if name == "" {
			continue
		}
		ver := ""
		if len(f.Installed) > 0 {
			ver = strings.TrimSpace(f.Installed[0].Version)
		}
		if ver == "" {
			ver = "unknown"
		}
		purl := "pkg:brew/" + name + "@" + ver
		comps = append(comps, OSComponent{
			Name:    "brew:" + name,
			Version: ver,
			PURL:    purl,
			Meta:    map[string]string{"brew:name": name},
		})
	}
	// Casks: brew list --cask + brew info --json=v2 --cask <...>
	caskOut, _ := runCmdAllowNonZero(ctx, "brew", "list", "--cask")
	casks := splitLines(strings.TrimSpace(string(caskOut)))
	if len(casks) > 0 {
		for _, chunk := range chunkStrings(casks, 50) {
			args := append([]string{"info", "--json=v2", "--cask"}, chunk...)
			b, e := runCmdAllowNonZero(ctx, "brew", args...)
			b = stripToLikelyJSON(b)
			if e != nil && len(b) == 0 {
				continue
			}
			var ci brewInfoV2
			if json.Unmarshal(b, &ci) != nil {
				continue
			}
			for _, c := range ci.Casks {
				name := strings.TrimSpace(c.Token)
				ver := strings.TrimSpace(c.Version)
				if name == "" {
					continue
				}
				if ver == "" {
					ver = "unknown"
				}
				purl := "pkg:brew/" + name + "@" + ver
				comps = append(comps, OSComponent{
					Name:    "brew-cask:" + name,
					Version: ver,
					PURL:    purl,
					Meta:    map[string]string{"brew:cask": "true"},
				})
			}
		}
	}

	owners := map[string]string{}
	if !includeOwners {
		return comps, owners, nil
	}

	// Owners map: brew list --verbose <pkg> for formulae, and caskroom dirs for casks (best-effort).
	formulae := []string{}
	for _, f := range info.Formulae {
		if f.Name != "" {
			formulae = append(formulae, f.Name)
		}
	}
	if maxPkgs > 0 && len(formulae) > maxPkgs {
		formulae = formulae[:maxPkgs]
	}
	own, err := brewOwnersByListing(ctx, formulae)
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARN: brew owners listing: %v\n", err)
	}
	for pth, owner := range own {
		owners[pth] = "brew:" + owner
	}
	// Cask owners: try /opt/homebrew/Caskroom and /usr/local/Caskroom
	for _, c := range casks {
		addCaskroomOwners(owners, c)
	}

	return comps, owners, nil
}

func brewOwnersByListing(ctx context.Context, pkgs []string) (map[string]string, error) {
	owners := map[string]string{}
	if len(pkgs) == 0 {
		return owners, nil
	}
	workers := runtime.NumCPU()
	if workers < 4 {
		workers = 4
	}
	type job struct{ name string }
	type res struct {
		name  string
		paths []string
		err   error
	}
	jobs := make(chan job, workers*2)
	results := make(chan res, workers*2)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				out, e := runCmdAllowNonZero(ctx, "brew", "list", "--verbose", j.name)
				var paths []string
				if e == nil || len(out) > 0 {
					paths = splitLines(string(out))
				}
				results <- res{name: j.name, paths: paths, err: e}
			}
		}()
	}
	go func() {
		for _, p := range pkgs {
			jobs <- job{name: p}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	var firstErr error
	for r := range results {
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		for _, p := range r.paths {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(p, "/") && p != "/" {
				if _, ok := owners[p]; !ok {
					owners[p] = r.name
				}
			}
		}
	}
	return owners, firstErr
}

func addCaskroomOwners(owners map[string]string, cask string) {
	if cask == "" {
		return
	}
	roots := []string{"/opt/homebrew/Caskroom", "/usr/local/Caskroom"}
	for _, r := range roots {
		base := filepath.Join(r, cask)
		ents, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !e.IsDir() {
				continue
			}
			verDir := filepath.Join(base, e.Name())
			_ = filepath.WalkDir(verDir, func(path string, de os.DirEntry, err error) error {
				if err != nil {
					return nil
				}
				if de.IsDir() {
					return nil
				}
				if strings.HasPrefix(path, "/") {
					if _, ok := owners[path]; !ok {
						owners[path] = "brew-cask:" + cask
					}
				}
				return nil
			})
		}
	}
}

/* ----------------------------- MacPorts ----------------------------- */

func macportsInventory(ctx context.Context, includeOwners bool, maxPkgs int) ([]OSComponent, map[string]string, error) {
	out, err := runCmdAllowNonZero(ctx, "port", "installed")
	if err != nil && len(out) == 0 {
		return nil, nil, err
	}
	lines := splitLines(string(out))
	type mp struct{ name, ver string }
	var pkgs []mp
	for _, l := range lines {
		// typical: "zlib @1.2.13_0 (active)"
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "The following") {
			continue
		}
		fields := strings.Fields(l)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		ver := strings.TrimPrefix(fields[1], "@")
		if name == "" || ver == "" {
			continue
		}
		pkgs = append(pkgs, mp{name: name, ver: ver})
	}
	if maxPkgs > 0 && len(pkgs) > maxPkgs {
		pkgs = pkgs[:maxPkgs]
	}
	var comps []OSComponent
	for _, p := range pkgs {
		purl := "pkg:macports/" + p.name + "@" + p.ver
		comps = append(comps, OSComponent{
			Name:    "macports:" + p.name,
			Version: p.ver,
			PURL:    purl,
			Meta:    map[string]string{"macports:name": p.name},
		})
	}

	owners := map[string]string{}
	if !includeOwners {
		return comps, owners, nil
	}

	// Build owners map via `port contents <pkg>`
	workers := runtime.NumCPU()
	if workers < 4 {
		workers = 4
	}
	type job struct{ p mp }
	type res struct {
		p     mp
		paths []string
		err   error
	}
	jobs := make(chan job, workers*2)
	results := make(chan res, workers*2)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				out, e := runCmdAllowNonZero(ctx, "port", "contents", j.p.name)
				var paths []string
				if e == nil || len(out) > 0 {
					paths = splitLines(string(out))
				}
				results <- res{p: j.p, paths: paths, err: e}
			}
		}()
	}
	go func() {
		for _, p := range pkgs {
			jobs <- job{p: p}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	var firstErr error
	for r := range results {
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		for _, p := range r.paths {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(p, "/") && p != "/" {
				if _, ok := owners[p]; !ok {
					owners[p] = "macports:" + r.p.name
				}
			}
		}
	}
	return comps, owners, firstErr
}

/* ----------------------------- pkgutil receipts ----------------------------- */

func pkgutilInventory(ctx context.Context, includeOwners bool, maxPkgs int) ([]OSComponent, map[string]string, error) {
	out, err := runCmdAllowNonZero(ctx, "pkgutil", "--pkgs")
	if err != nil && len(out) == 0 {
		return nil, nil, err
	}
	ids := splitLines(string(out))
	if maxPkgs > 0 && len(ids) > maxPkgs {
		ids = ids[:maxPkgs]
	}
	var comps []OSComponent
	owners := map[string]string{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		ver := pkgutilPkgVersion(ctx, id)
		if ver == "" {
			ver = "unknown"
		}
		purl := "pkg:apple/" + urlQueryEscapeLite(id) + "@" + ver
		comps = append(comps, OSComponent{
			Name:    "pkgutil:" + id,
			Version: ver,
			PURL:    purl,
			Meta:    map[string]string{"pkgutil:id": id},
		})
	}

	if !includeOwners {
		return comps, owners, nil
	}

	workers := runtime.NumCPU()
	if workers < 4 {
		workers = 4
	}
	type job struct{ id string }
	type res struct {
		id    string
		paths []string
		err   error
	}
	jobs := make(chan job, workers*2)
	results := make(chan res, workers*2)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				out, e := runCmdAllowNonZero(ctx, "pkgutil", "--files", j.id)
				var paths []string
				if e == nil || len(out) > 0 {
					paths = splitLines(string(out))
				}
				results <- res{id: j.id, paths: paths, err: e}
			}
		}()
	}
	go func() {
		for _, id := range ids {
			jobs <- job{id: id}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	var firstErr error
	for r := range results {
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		owner := "pkgutil:" + r.id
		for _, rel := range r.paths {
			rel = strings.TrimSpace(rel)
			if rel == "" {
				continue
			}
			abs := rel
			if !strings.HasPrefix(rel, "/") {
				abs = "/" + rel
			}
			if _, ok := owners[abs]; !ok {
				owners[abs] = owner
			}
		}
	}
	return comps, owners, firstErr
}

func pkgutilPkgVersion(ctx context.Context, id string) string {
	out, err := runCmdAllowNonZero(ctx, "pkgutil", "--pkg-info", id)
	if err != nil && len(out) == 0 {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "version:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "version:"))
		}
	}
	return ""
}

/* ----------------------------- Windows Stub + Noop ----------------------------- */

type NoopProvider struct{}

func (p *NoopProvider) Name() string { return "none" }
func (p *NoopProvider) Detect(ctx context.Context, root string) bool { return true }
func (p *NoopProvider) ListComponents(ctx context.Context, root string) ([]OSComponent, error) {
	return nil, nil
}
func (p *NoopProvider) OwnedPaths(ctx context.Context, root string) (map[string]bool, error) {
	return map[string]bool{}, nil
}
func (p *NoopProvider) OwnerOf(ctx context.Context, root, relPath string) (string, error) { return "", nil }
func (p *NoopProvider) VerifyFile(ctx context.Context, root, relPath string) (bool, string) {
	return true, ""
}

type WindowsStubProvider struct{}

func (p *WindowsStubProvider) Name() string { return "windows-stub" }
func (p *WindowsStubProvider) Detect(ctx context.Context, root string) bool {
	_, err := os.Stat(joinRoot(root, "/Windows/System32"))
	return err == nil
}
func (p *WindowsStubProvider) ListComponents(ctx context.Context, root string) ([]OSComponent, error) {
	return nil, nil
}
func (p *WindowsStubProvider) OwnedPaths(ctx context.Context, root string) (map[string]bool, error) {
	return map[string]bool{}, nil
}
func (p *WindowsStubProvider) OwnerOf(ctx context.Context, root, relPath string) (string, error) { return "", nil }
func (p *WindowsStubProvider) VerifyFile(ctx context.Context, root, relPath string) (bool, string) {
	return true, ""
}

/* ============================= OS Evidence Integration ============================= */

func addOSEvidence(ctx context.Context, root string, provider OSPackageProvider, osComponents []OSComponent, ev *EvidenceIndex, rpmEvidenceMode string) {
	if ev == nil {
		return
	}
	pkgNameToRef := map[string]string{}
	for _, oc := range osComponents {
		pkgNameToRef[oc.Name] = bomRefFor(oc.PURL, "")
	}
	if provider.Name() == "rpm" && strings.ToLower(strings.TrimSpace(rpmEvidenceMode)) == "full" {
		workers := runtime.NumCPU()
		if workers < 4 {
			workers = 4
		}
		owners, err := rpmPathOwnersFull(ctx, root, workers)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN: rpm full evidence had errors: %v\n", err)
		}
		added := 0
		for path, ownerName := range owners {
			ref := pkgNameToRef[ownerName]
			if ref == "" {
				continue
			}
			ev.AddClaim(ref, EvidenceFileEntry{Path: path})
			added++
		}
		fmt.Fprintf(os.Stderr, "OS evidence (rpm full): added %d file claims\n", added)
		return
	}
	if ep, ok := provider.(OSEvidenceProvider); ok {
		owners, err := ep.PathOwners(ctx, root)
		if err != nil {
			fmt.Fprintf(os.Stderr, "WARN: os evidence owners map failed: %v\n", err)
			return
		}
		added := 0
		for path, owner := range owners {
			if path == "" || !strings.HasPrefix(path, "/") || owner == "" {
				continue
			}
			lookup := owner
			if provider.Name() == "dpkg" {
				lookup = dpkgNormalizeOwnerName(owner)
			}
			ref := pkgNameToRef[lookup]
			if ref == "" {
				continue
			}
			ev.AddClaim(ref, EvidenceFileEntry{Path: path})
			added++
		}
		fmt.Fprintf(os.Stderr, "OS evidence (%s): added %d file claims\n", provider.Name(), added)
		return
	}
	fmt.Fprintf(os.Stderr, "OS evidence: provider=%s uses scanned-only claims.\n", provider.Name())
}

/* ============================= RPM Full Evidence ============================= */

type rpmPkgInfo struct {
	PkgID string
	Name  string
}

func rpmListPackages(ctx context.Context, root string) ([]rpmPkgInfo, error) {
	qf := "%{NAME}|%{VERSION}|%{RELEASE}|%{ARCH}\n"
	args := []string{}
	if root != "/" {
		args = append(args, "--root", root)
	}
	args = append(args, "-qa", "--qf", qf)
	out, err := runCmd(ctx, "rpm", args...)
	if err != nil {
		return nil, err
	}
	var pkgs []rpmPkgInfo
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		parts := strings.Split(line, "|")
		if len(parts) != 4 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		ver := strings.TrimSpace(parts[1])
		rel := strings.TrimSpace(parts[2])
		arch := strings.TrimSpace(parts[3])
		if name == "" || ver == "" || rel == "" || arch == "" {
			continue
		}
		pkgid := fmt.Sprintf("%s-%s-%s.%s", name, ver, rel, arch)
		pkgs = append(pkgs, rpmPkgInfo{PkgID: pkgid, Name: name})
	}
	return pkgs, nil
}

func rpmListFilesForPkg(ctx context.Context, root string, pkgid string) ([]string, error) {
	args := []string{}
	if root != "/" {
		args = append(args, "--root", root)
	}
	args = append(args, "-ql", pkgid)
	out, err := runCmdAllowNonZero(ctx, "rpm", args...)
	if err != nil && len(out) == 0 {
		return nil, err
	}
	var paths []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(p, "/") && p != "/" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

func rpmPathOwnersFull(ctx context.Context, root string, workers int) (map[string]string, error) {
	if workers <= 0 {
		workers = 8
	}
	pkgs, err := rpmListPackages(ctx, root)
	if err != nil {
		return nil, err
	}
	type job struct{ pkg rpmPkgInfo }
	type result struct {
		pkgName string
		paths   []string
		err     error
	}
	jobs := make(chan job, workers*2)
	results := make(chan result, workers*2)
	for i := 0; i < workers; i++ {
		go func() {
			for j := range jobs {
				paths, e := rpmListFilesForPkg(ctx, root, j.pkg.PkgID)
				results <- result{pkgName: j.pkg.Name, paths: paths, err: e}
			}
		}()
	}
	go func() {
		for _, p := range pkgs {
			jobs <- job{pkg: p}
		}
		close(jobs)
	}()
	owners := make(map[string]string, 1<<20)
	var firstErr error
	for i := 0; i < len(pkgs); i++ {
		r := <-results
		if r.err != nil && firstErr == nil {
			firstErr = r.err
		}
		for _, path := range r.paths {
			if _, ok := owners[path]; !ok {
				owners[path] = r.pkgName
			}
		}
	}
	return owners, firstErr
}

/* ============================= npm package-lock v2/v3 ============================= */

type NpmLock struct {
	Name     string                `json:"name"`
	Version  string                `json:"version"`
	Packages map[string]NpmLockPkg `json:"packages"`
}

type NpmLockPkg struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Dependencies map[string]string `json:"dependencies"`
	Dev          bool              `json:"dev"`
	Optional     bool              `json:"optional"`
}

func collectNpm(root string, scanDirs []string) ([]CdxComponent, []CdxDependency) {
	lockFiles := findFiles(root, scanDirs, map[string]bool{"package-lock.json": true, "npm-shrinkwrap.json": true})
	var comps []CdxComponent
	var deps []CdxDependency
	for _, lf := range lockFiles {
		c, d, e := npmFromPackageLock(lf)
		if e == nil {
			comps = append(comps, c...)
			deps = append(deps, d...)
		}
	}
	return comps, deps
}

func npmBomRef(purl, packagesKey string) string {
	if packagesKey == "" {
		return purl + "#root"
	}
	return purl + "#" + packagesKey
}

func npmFromPackageLock(lockPath string) (comps []CdxComponent, deps []CdxDependency, err error) {
	b, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, nil, err
	}
	var lock NpmLock
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, nil, err
	}
	if len(lock.Packages) == 0 {
		return nil, nil, nil
	}
	refByKey := map[string]string{}
	pkgByKey := map[string]NpmLockPkg{}
	for k, p := range lock.Packages {
		pkgByKey[k] = p
		if p.Name == "" || p.Version == "" {
			continue
		}
		purl := "pkg:npm/" + p.Name + "@" + p.Version
		ref := npmBomRef(purl, k)
		refByKey[k] = ref
		comps = append(comps, CdxComponent{
			BomRef:  ref,
			Type:    "library",
			Name:    p.Name,
			Version: p.Version,
			PURL:    purl,
			Properties: []CdxProperty{
				{Name: "sbom:origin", Value: "package-lock"},
				{Name: "sbom:lockfile", Value: lockPath},
				{Name: "npm:packagesKey", Value: k},
				{Name: "npm:dev", Value: fmt.Sprintf("%t", p.Dev)},
				{Name: "npm:optional", Value: fmt.Sprintf("%t", p.Optional)},
			},
		})
	}
	rootRef := ""
	if rp, ok := pkgByKey[""]; ok && rp.Name != "" && rp.Version != "" {
		rpurl := "pkg:npm/" + rp.Name + "@" + rp.Version
		rootRef = npmBomRef(rpurl, "")
		comps = append(comps, CdxComponent{
			BomRef:  rootRef,
			Type:    "application",
			Name:    rp.Name,
			Version: rp.Version,
			PURL:    rpurl,
			Properties: []CdxProperty{
				{Name: "sbom:origin", Value: "package-lock"},
				{Name: "sbom:lockfile", Value: lockPath},
			},
		})
	}
	refDeps := map[string]map[string]bool{}
	ensure := func(ref string) {
		if ref != "" && refDeps[ref] == nil {
			refDeps[ref] = map[string]bool{}
		}
	}
	for key, p := range pkgByKey {
		srcRef := ""
		if key == "" {
			srcRef = rootRef
		} else {
			srcRef = refByKey[key]
		}
		if srcRef == "" {
			continue
		}
		ensure(srcRef)
		for depName := range p.Dependencies {
			_, depRef := resolveNpmDepKey(key, depName, refByKey)
			if depRef != "" {
				refDeps[srcRef][depRef] = true
			}
		}
	}
	for ref, set := range refDeps {
		var lst []string
		for d := range set {
			lst = append(lst, d)
		}
		sort.Strings(lst)
		deps = append(deps, CdxDependency{Ref: ref, Dependencies: lst})
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })
	return comps, deps, nil
}

func resolveNpmDepKey(currentKey, depName string, refByKey map[string]string) (string, string) {
	base := currentKey
	for {
		tryKey := npmJoinKey(base, "node_modules", depName)
		if ref, ok := refByKey[tryKey]; ok {
			return tryKey, ref
		}
		next, ok := npmParentKey(base)
		if !ok {
			break
		}
		base = next
	}
	tryKey := npmJoinKey("", "node_modules", depName)
	if ref, ok := refByKey[tryKey]; ok {
		return tryKey, ref
	}
	return "", ""
}

func npmJoinKey(parts ...string) string {
	var cleaned []string
	for _, p := range parts {
		p = strings.Trim(p, "/")
		if p != "" {
			cleaned = append(cleaned, p)
		}
	}
	return strings.Join(cleaned, "/")
}

func npmParentKey(key string) (string, bool) {
	if key == "" {
		return "", false
	}
	parts := strings.Split(strings.Trim(key, "/"), "/")
	lastNM := -1
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == "node_modules" {
			lastNM = i
			break
		}
	}
	if lastNM == -1 {
		return "", false
	}
	return strings.Join(parts[:lastNM], "/"), true
}

/* ============================= npm node_modules evidence ============================= */

type npmPkgJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func npmNodeModulesEvidence(root string, scanDirs []string, ev *EvidenceIndex, maxPerPkg int, maxTotal int) ([]CdxComponent, []CdxDependency) {
	if ev == nil {
		return nil, nil
	}
	if maxPerPkg <= 0 {
		maxPerPkg = 2000
	}
	if maxTotal <= 0 {
		maxTotal = 200000
	}

	seenComp := map[string]bool{}
	var extraComps []CdxComponent
	depsByRef := map[string]map[string]bool{}

	totalClaims := 0

	// Walk scan dirs, but only descend into node_modules trees.
	for _, d := range scanDirs {
		start := joinRoot(root, d)
		_ = filepath.WalkDir(start, func(path string, de os.DirEntry, err error) error {
			if err != nil || !de.IsDir() {
				return nil
			}
			if filepath.Base(path) != "node_modules" {
				return nil
			}

			// Enumerate packages directly under this node_modules.
			entries, err := os.ReadDir(path)
			if err != nil {
				return filepath.SkipDir
			}
			for _, e := range entries {
				name := e.Name()
				if name == ".bin" {
					continue
				}
				if strings.HasPrefix(name, ".") {
					continue
				}

				// Handle scoped packages: @scope/<pkg>
				if strings.HasPrefix(name, "@") && e.IsDir() {
					scopeDir := filepath.Join(path, name)
					scoped, _ := os.ReadDir(scopeDir)
					for _, se := range scoped {
						if !se.IsDir() {
							continue
						}
						pkgDir := filepath.Join(scopeDir, se.Name())
						_, addedClaims := npmEvidenceForPkgDir(root, pkgDir, ev, maxPerPkg, maxTotal-totalClaims, seenComp, &extraComps, depsByRef)
						totalClaims += addedClaims
						if totalClaims >= maxTotal {
							return filepath.SkipDir
						}
					}
					continue
				}

				if !e.IsDir() {
					continue
				}
				pkgDir := filepath.Join(path, name)
				_, addedClaims := npmEvidenceForPkgDir(root, pkgDir, ev, maxPerPkg, maxTotal-totalClaims, seenComp, &extraComps, depsByRef)
				totalClaims += addedClaims
				if totalClaims >= maxTotal {
					return filepath.SkipDir
				}
			}

			// We managed this node_modules explicitly; don't recurse further from WalkDir.
			return filepath.SkipDir
		})
	}

	fmt.Fprintf(os.Stderr, "npm evidence: claimed %d files (cap=%d)\n", totalClaims, maxTotal)

	// Build dependency edges discovered via package.json dependency resolution
	var deps []CdxDependency
	for ref, set := range depsByRef {
		var lst []string
		for d := range set {
			lst = append(lst, d)
		}
		sort.Strings(lst)
		deps = append(deps, CdxDependency{Ref: ref, Dependencies: lst})
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })

	return extraComps, deps
}

func npmEvidenceForPkgDir(root string, pkgDir string, ev *EvidenceIndex, maxPerPkg int, remaining int, seenComp map[string]bool, extraComps *[]CdxComponent, depsByRef map[string]map[string]bool) (bool, int) {
	if remaining <= 0 {
		return false, 0
	}
	pj := filepath.Join(pkgDir, "package.json")
	b, err := os.ReadFile(pj)
	if err != nil {
		return false, 0
	}
	var meta npmPkgJSON
	if json.Unmarshal(b, &meta) != nil {
		return false, 0
	}
	if strings.TrimSpace(meta.Name) == "" || strings.TrimSpace(meta.Version) == "" {
		return false, 0
	}

	purl := "pkg:npm/" + meta.Name + "@" + meta.Version
	ref := bomRefFor(purl, "")

	// Capture dependencies from package.json and resolve to installed versions within this package tree.
	// We resolve by looking under <pkgDir>/node_modules/<dep>/package.json (or scoped).
	var raw map[string]any
	_ = json.Unmarshal(b, &raw)
	depsNames := npmExtractDepNames(raw)
	if len(depsNames) > 0 {
		if depsByRef[ref] == nil {
			depsByRef[ref] = map[string]bool{}
		}
		for _, dn := range depsNames {
			depRef := npmResolveDepRef(root, pkgDir, dn)
			if depRef != "" {
				depsByRef[ref][depRef] = true
			}
		}
	}

	// Ensure component exists (canonical bom-ref = purl)
	if !seenComp[ref] {
		seenComp[ref] = true
		*extraComps = append(*extraComps, CdxComponent{
			BomRef:  ref,
			Type:    "library",
			Name:    meta.Name,
			Version: meta.Version,
			PURL:    purl,
			Properties: []CdxProperty{
				{Name: "sbom:origin", Value: "node_modules"},
				{Name: "npm:installPath", Value: toRelPath(root, pkgDir)},
			},
		})
	}

	claims := 0
	limit := maxPerPkg
	if remaining < limit {
		limit = remaining
	}

	// Enumerate files under the package dir, excluding nested node_modules.
	_ = filepath.WalkDir(pkgDir, func(path string, de os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if de.IsDir() {
			base := filepath.Base(path)
			if base == "node_modules" || base == ".git" || base == ".cache" {
				return filepath.SkipDir
			}
			return nil
		}
		if claims >= limit {
			return filepath.SkipDir
		}
		info, err := de.Info()
		if err != nil {
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel := toRelPath(root, path)
		ev.AddClaim(ref, EvidenceFileEntry{Path: rel})
		claims++
		return nil
	})

	return true, claims
}

func npmExtractDepNames(raw map[string]any) []string {
	seen := map[string]bool{}
	addMapKeys := func(v any) {
		m, ok := v.(map[string]any)
		if !ok {
			return
		}
		for k := range m {
			k = strings.TrimSpace(k)
			if k != "" {
				seen[k] = true
			}
		}
	}
	// Common sections
	addMapKeys(raw["dependencies"])
	addMapKeys(raw["optionalDependencies"])
	addMapKeys(raw["peerDependencies"])
	var out []string
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func npmResolveDepRef(root, pkgDir, depName string) string {
	depName = strings.TrimSpace(depName)
	if depName == "" {
		return ""
	}
	var pj string
	if strings.HasPrefix(depName, "@") {
		// @scope/name
		parts := strings.Split(depName, "/")
		if len(parts) != 2 {
			return ""
		}
		pj = filepath.Join(pkgDir, "node_modules", parts[0], parts[1], "package.json")
	} else {
		pj = filepath.Join(pkgDir, "node_modules", depName, "package.json")
	}
	b, err := os.ReadFile(pj)
	if err != nil {
		return ""
	}
	var meta npmPkgJSON
	if json.Unmarshal(b, &meta) != nil {
		return ""
	}
	if strings.TrimSpace(meta.Name) == "" || strings.TrimSpace(meta.Version) == "" {
		return ""
	}
	purl := "pkg:npm/" + meta.Name + "@" + meta.Version
	_ = root // keep signature consistent; root used by toRelPath elsewhere if needed
	return bomRefFor(purl, "")
}



/* ============================= pip dist-info + RECORD ============================= */

type Pep610DirectURL struct {
	URL     string `json:"url,omitempty"`
	DirInfo struct {
		Editable bool `json:"editable,omitempty"`
	} `json:"dir_info,omitempty"`
	VCSInfo struct {
		VCS       string `json:"vcs,omitempty"`
		CommitID  string `json:"commit_id,omitempty"`
		Requested string `json:"requested_revision,omitempty"`
	} `json:"vcs_info,omitempty"`
	ArchiveInfo struct {
		Hashes map[string]string `json:"hashes,omitempty"`
	} `json:"archive_info,omitempty"`
}

type PyPkg struct {
	Name            string
	Version         string
	Requires        []string
	DistInfoRel     string
	SiteRootRel     string
	Installer       string
	WheelTag        string
	DirectURL       *Pep610DirectURL
	RecordCount     int
	RecordHasHashes bool
}

func normalizePypiName(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, "_", "-")
	return s
}

func parseRequiresDistName(req string) string {
	req = strings.TrimSpace(req)
	if req == "" {
		return ""
	}
	if i := strings.Index(req, ";"); i >= 0 {
		req = strings.TrimSpace(req[:i])
	}
	if req == "" {
		return ""
	}
	name := req
	if i := strings.IndexAny(name, " ("); i > 0 {
		name = name[:i]
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if i := strings.Index(name, "["); i > 0 {
		name = name[:i]
	}
	return normalizePypiName(name)
}

func parsePyMetadata(metadataPath string) (name, version string, requires []string, err error) {
	b, err := os.ReadFile(metadataPath)
	if err != nil {
		return "", "", nil, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Name: ") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name: "))
		} else if strings.HasPrefix(line, "Version: ") {
			version = strings.TrimSpace(strings.TrimPrefix(line, "Version: "))
		} else if strings.HasPrefix(line, "Requires-Dist: ") {
			req := strings.TrimSpace(strings.TrimPrefix(line, "Requires-Dist: "))
			n := parseRequiresDistName(req)
			if n != "" {
				requires = append(requires, n)
			}
		}
	}
	if name == "" || version == "" {
		return "", "", nil, fmt.Errorf("missing Name/Version in %s", metadataPath)
	}
	return name, version, requires, nil
}

func readSmallFile(path string, max int64) string {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() <= 0 || fi.Size() > max {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func parseWheelTag(wheelPath string) string {
	b, err := os.ReadFile(wheelPath)
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "Tag: ") {
			return strings.TrimSpace(strings.TrimPrefix(line, "Tag: "))
		}
	}
	return ""
}

func parseDirectURL(path string) *Pep610DirectURL {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var d Pep610DirectURL
	if json.Unmarshal(b, &d) != nil {
		return nil
	}
	if d.URL == "" && d.VCSInfo.VCS == "" && len(d.ArchiveInfo.Hashes) == 0 {
		return nil
	}
	return &d
}

func pypiPurl(name, version string) string {
	return "pkg:pypi/" + normalizePypiName(name) + "@" + strings.TrimSpace(version)
}

func pipBomRef(purl, distInfoRelPath string) string {
	return purl + "#" + distInfoRelPath
}

func parsePipRecord(root string, distInfoAbs string) (files []EvidenceFileEntry, hasHashes bool) {
	recordPath := filepath.Join(distInfoAbs, "RECORD")
	b, err := os.ReadFile(recordPath)
	if err != nil {
		return nil, false
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := sc.Text()
		f1, f2, _, ok := splitCsv3(line)
		if !ok {
			continue
		}
		p := strings.TrimSpace(f1)
		if p == "" {
			continue
		}
		abs := normalizeRecordPathToAbs(root, distInfoAbs, p)
		if abs == "" {
			continue
		}
		entry := EvidenceFileEntry{Path: abs}
		h := strings.TrimSpace(f2)
		if h != "" {
			alg, val := parseRecordHash(h)
			if alg != "" && val != "" {
				entry.RecordAlg = alg
				entry.RecordHash = val
				hasHashes = true
			}
		}
		files = append(files, entry)
	}
	return files, hasHashes
}

func parseRecordHash(s string) (alg, val string) {
	i := strings.Index(s, "=")
	if i <= 0 {
		return "", ""
	}
	alg = strings.ToLower(strings.TrimSpace(s[:i]))
	val = strings.TrimSpace(s[i+1:])
	if alg == "" || val == "" {
		return "", ""
	}
	return alg, val
}

func normalizeRecordPathToAbs(root, distInfoAbs, recordPath string) string {
	recordPath = strings.TrimSpace(recordPath)
	recordPath = strings.Trim(recordPath, `"'`)
	if strings.HasPrefix(recordPath, "/") {
		return recordPath
	}
	siteAbs := filepath.Dir(distInfoAbs)
	abs := filepath.Clean(filepath.Join(siteAbs, recordPath))
	rel := toRelPath(root, abs)
	if !strings.HasPrefix(rel, "/") {
		return ""
	}
	return rel
}

func splitCsv3(line string) (a, b, c string, ok bool) {
	var fields []string
	var cur strings.Builder
	inQuotes := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		switch ch {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if inQuotes {
				cur.WriteByte(ch)
			} else {
				fields = append(fields, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(ch)
		}
	}
	fields = append(fields, cur.String())
	if len(fields) < 3 {
		return "", "", "", false
	}
	return strings.TrimSpace(fields[0]), strings.TrimSpace(fields[1]), strings.TrimSpace(fields[2]), true
}

func pipFromDistInfo(root string, scanRoots []string, ev *EvidenceIndex) (comps []CdxComponent, deps []CdxDependency) {
	refDeps := map[string]map[string]bool{}
	type inst struct {
		ref         string
		siteRootRel string
	}
	byName := map[string][]inst{}
	pkgs := map[string]*PyPkg{}
	seen := map[string]bool{}

	for _, start := range scanRoots {
		abs := joinRoot(root, start)
		_ = filepath.WalkDir(abs, func(path string, de os.DirEntry, err error) error {
			if err != nil || !de.IsDir() {
				return nil
			}
			base := strings.ToLower(filepath.Base(path))
			if base == "__pycache__" || base == ".cache" {
				return filepath.SkipDir
			}
			if !strings.HasSuffix(base, ".dist-info") {
				return nil
			}

			distAbs := path
			distRel := toRelPath(root, distAbs)
			siteRootRel := toRelPath(root, filepath.Dir(distAbs))

			name, ver, reqs, e := parsePyMetadata(filepath.Join(distAbs, "METADATA"))
			if e != nil {
				return filepath.SkipDir
			}

			key := normalizePypiName(name) + "@" + ver + "|" + distRel
			if seen[key] {
				return filepath.SkipDir
			}
			seen[key] = true

			purl := pypiPurl(name, ver)
			ref := pipBomRef(purl, distRel)

			recordFiles, recordHasHashes := parsePipRecord(root, distAbs)
			if ev != nil {
				for _, rf := range recordFiles {
					ev.AddClaim(ref, rf)
				}
			}

			p := &PyPkg{
				Name:            name,
				Version:         ver,
				Requires:        reqs,
				DistInfoRel:     distRel,
				SiteRootRel:     siteRootRel,
				Installer:       readSmallFile(filepath.Join(distAbs, "INSTALLER"), 4096),
				WheelTag:        parseWheelTag(filepath.Join(distAbs, "WHEEL")),
				DirectURL:       parseDirectURL(filepath.Join(distAbs, "direct_url.json")),
				RecordCount:     len(recordFiles),
				RecordHasHashes: recordHasHashes,
			}
			pkgs[distRel] = p

			props := []CdxProperty{
				{Name: "sbom:origin", Value: "python-dist-info"},
				{Name: "python:distInfo", Value: distRel},
				{Name: "python:siteRoot", Value: siteRootRel},
				{Name: "python:recordCount", Value: fmt.Sprintf("%d", p.RecordCount)},
				{Name: "python:recordHasHashes", Value: fmt.Sprintf("%t", p.RecordHasHashes)},
			}
			if p.Installer != "" {
				props = append(props, CdxProperty{Name: "python:installer", Value: p.Installer})
			}
			if p.WheelTag != "" {
				props = append(props, CdxProperty{Name: "python:wheelTag", Value: p.WheelTag})
			}
			if p.DirectURL != nil {
				if p.DirectURL.URL != "" {
					props = append(props, CdxProperty{Name: "python:directUrl", Value: p.DirectURL.URL})
				}
				if p.DirectURL.DirInfo.Editable {
					props = append(props, CdxProperty{Name: "python:editable", Value: "true"})
				}
				if p.DirectURL.VCSInfo.VCS != "" {
					props = append(props, CdxProperty{Name: "python:vcs", Value: p.DirectURL.VCSInfo.VCS})
				}
				if p.DirectURL.VCSInfo.CommitID != "" {
					props = append(props, CdxProperty{Name: "python:vcsCommit", Value: p.DirectURL.VCSInfo.CommitID})
				}
				if p.DirectURL.VCSInfo.Requested != "" {
					props = append(props, CdxProperty{Name: "python:vcsRequested", Value: p.DirectURL.VCSInfo.Requested})
				}
				if h, ok := p.DirectURL.ArchiveInfo.Hashes["sha256"]; ok && h != "" {
					props = append(props, CdxProperty{Name: "python:archiveSha256", Value: h})
				}
			}

			comps = append(comps, CdxComponent{
				BomRef:     ref,
				Type:       "library",
				Name:       p.Name,
				Version:    p.Version,
				PURL:       purl,
				Properties: props,
			})

			byName[normalizePypiName(name)] = append(byName[normalizePypiName(name)], inst{ref: ref, siteRootRel: siteRootRel})
			if refDeps[ref] == nil {
				refDeps[ref] = map[string]bool{}
			}
			return filepath.SkipDir
		})
	}

	for _, p := range pkgs {
		srcRef := pipBomRef(pypiPurl(p.Name, p.Version), p.DistInfoRel)
		if refDeps[srcRef] == nil {
			refDeps[srcRef] = map[string]bool{}
		}
		for _, depName := range p.Requires {
			instances := byName[depName]
			if len(instances) == 0 {
				continue
			}
			var chosen []inst
			for _, it := range instances {
				if it.siteRootRel == p.SiteRootRel {
					chosen = append(chosen, it)
				}
			}
			if len(chosen) == 0 {
				chosen = instances
			}
			for _, it := range chosen {
				refDeps[srcRef][it.ref] = true
			}
		}
	}

	for ref, set := range refDeps {
		var lst []string
		for d := range set {
			lst = append(lst, d)
		}
		sort.Strings(lst)
		deps = append(deps, CdxDependency{Ref: ref, Dependencies: lst})
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].Ref < deps[j].Ref })
	return comps, deps
}

/* ============================= Candidate -> CycloneDX ============================= */

func candidateToCdxComponents(cands []Candidate) []CdxComponent {
	var out []CdxComponent
	for _, c := range cands {
		if c.OSOwned && c.OSVerifyOK {
			continue
		}
		props := []CdxProperty{
			{Name: "sbom:path", Value: c.RelPath},
			{Name: "fs:mtime", Value: c.MTime.UTC().Format(time.RFC3339Nano)},
			{Name: "fs:size", Value: fmt.Sprintf("%d", c.Size)},
			{Name: "fs:mode", Value: fmt.Sprintf("%#o", uint32(c.Mode.Perm()))},
			{Name: "detected:type", Value: c.Type},
		}
		if c.OSOwned {
			props = append(props, CdxProperty{Name: "sbom:origin", Value: "os-owned-modified"})
			if c.OSPackage != "" {
				props = append(props, CdxProperty{Name: "os:owning-package", Value: c.OSPackage})
			}
			if c.OSVerifyOut != "" {
				props = append(props, CdxProperty{Name: "os:verify", Value: c.OSVerifyOut})
			}
		} else {
			props = append(props, CdxProperty{Name: "sbom:origin", Value: "unowned"})
		}
		if c.HighPriority {
			props = append(props, CdxProperty{Name: "triage:highPriority", Value: "true"})
		}
		comp := CdxComponent{
			Type:       "file",
			Name:       c.RelPath,
			Properties: props,
		}
		if c.SHA256 != "" {
			comp.Hashes = []CdxHash{{Alg: "SHA-256", Content: c.SHA256}}
			comp.PURL = "pkg:generic/unknown@sha256-" + c.SHA256
		}
		if c.HashLookup != nil && c.HashLookup.Found {
			comp.Properties = append(comp.Properties, CdxProperty{Name: "hashlookup:found", Value: "true"})
			if len(c.HashLookup.Sources) > 0 {
				comp.Properties = append(comp.Properties, CdxProperty{Name: "hashlookup:sources", Value: strings.Join(c.HashLookup.Sources, ",")})
			}
		}
		comp.BomRef = bomRefFor(comp.PURL, c.SHA256)
		out = append(out, comp)
	}
	return out
}

/* ============================= Hashlookup ============================= */

func circlHashLookup(ctx context.Context, baseURL, sha string) (*HashLookup, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(baseURL, "/")+"/"+sha, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	hl := &HashLookup{Raw: body}
	if resp.StatusCode == 200 && len(bytes.TrimSpace(body)) > 0 && !bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
		hl.Found = true
		var tmp map[string]any
		if json.Unmarshal(body, &tmp) == nil {
			if v, ok := tmp["sources"].([]any); ok {
				for _, s := range v {
					if ss, ok := s.(string); ok {
						hl.Sources = append(hl.Sources, ss)
					}
				}
			}
		}
		return hl, nil
	}
	hl.Found = false
	return hl, nil
}

/* ============================= Scanning ============================= */

func scanCandidates(
	ctx context.Context,
	root string,
	scanDirs []string,
	owned map[string]bool,
	provider OSPackageProvider,
	baseline time.Time,
	doHashLookup bool,
	hashLookupURL string,
	ev *EvidenceIndex,
	pkgNameToRef map[string]string,
) []Candidate {
	var cands []Candidate
	for _, d := range scanDirs {
		abs := joinRoot(root, d)
		_ = filepath.WalkDir(abs, func(path string, de os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if de.IsDir() {
				base := filepath.Base(path)
				if base == "node_modules" || base == ".git" || base == ".cache" || base == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := de.Info()
			if err != nil {
				return nil
			}
			typ, ok := classify(path, info)
			if !ok {
				return nil
			}
			relPath := toRelPath(root, path)
			c := Candidate{
				Path:    path,
				RelPath: relPath,
				Mode:    info.Mode(),
				Size:    info.Size(),
				MTime:   info.ModTime(),
				Type:    typ,
			}
			if owned[relPath] {
				c.OSOwned = true
				pkg, _ := provider.OwnerOf(ctx, root, relPath)
				c.OSPackage = pkg
				ok, out := provider.VerifyFile(ctx, root, relPath)
				c.OSVerifyOK = ok
				if !ok {
					c.OSVerifyOut = out
				}
				// scanned-only OS claims
				if ev != nil && c.OSPackage != "" && pkgNameToRef != nil {
					ownerName := c.OSPackage
					if provider.Name() == "dpkg" {
						ownerName = dpkgNormalizeOwnerName(ownerName)
					}
					ref := pkgNameToRef[ownerName]
					if ref == "" && provider.Name() == "rpm" {
						if i := strings.Index(ownerName, "-"); i > 0 {
							ref = pkgNameToRef[ownerName[:i]]
						}
					}
					if ref != "" {
						ev.AddClaim(ref, EvidenceFileEntry{Path: relPath})
					}
				}
			} else {
				c.OSVerifyOK = true
			}
			if c.MTime.After(baseline) && (!c.OSOwned || !c.OSVerifyOK) {
				c.HighPriority = true
			}
			if !c.OSOwned || !c.OSVerifyOK {
				sum, err := sha256File(path)
				if err == nil {
					c.SHA256 = sum
					if doHashLookup {
						hl, _ := circlHashLookup(ctx, hashLookupURL, sum)
						c.HashLookup = hl
					}
				}
			}
			cands = append(cands, c)
			return nil
		})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].HighPriority != cands[j].HighPriority {
			return cands[i].HighPriority
		}
		return cands[i].MTime.After(cands[j].MTime)
	})
	return cands
}

/* ============================= Attribution Breakdown (Coverage) ============================= */

func emitAttributionBreakdown(root string, scanDirs []string, owned map[string]bool, ev *EvidenceIndex, provider OSPackageProvider, cands []Candidate) {
	// Build pip/npm claimed path sets from evidence (pip RECORD claims; npm node_modules claims).
	pipClaimed := map[string]bool{}
	npmClaimed := map[string]bool{}
	if ev != nil {
		for path, refs := range ev.Files {
			for _, r := range refs {
				if strings.HasPrefix(r, "pkg:pypi/") {
					pipClaimed[path] = true
				} else if strings.HasPrefix(r, "pkg:npm/") {
					npmClaimed[path] = true
				}
			}
		}
	}

	var total int

	var osOnly, pipOnly, npmOnly int
	var osPip, osNpm, pipNpm, osPipNpm int
	var unclaimed int

	var unclaimedExec int

	skipDir := func(base string) bool {
		return base == "node_modules" || base == ".git" || base == ".cache" || base == "__pycache__"
	}

	for _, d := range scanDirs {
		abs := joinRoot(root, d)
		_ = filepath.WalkDir(abs, func(path string, de os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if de.IsDir() {
				if skipDir(filepath.Base(path)) {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := de.Info()
			if err != nil {
				return nil
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			rel := toRelPath(root, path)
			total++

			isOS := owned[rel]
			isPip := pipClaimed[rel]
			isNpm := npmClaimed[rel]

			switch {
			case isOS && isPip && isNpm:
				osPipNpm++
			case isOS && isPip:
				osPip++
			case isOS && isNpm:
				osNpm++
			case isPip && isNpm:
				pipNpm++
			case isOS:
				osOnly++
			case isPip:
				pipOnly++
			case isNpm:
				npmOnly++
			default:
				unclaimed++
				if (info.Mode() & 0111) != 0 {
					unclaimedExec++
				}
			}
			return nil
		})
	}

	// Candidate-focused stats (binaries/artifacts triage)
	var candTotal, candUnowned, candOSMod, candHigh int
	var candUnownedExec int
	for _, c := range cands {
		candTotal++
		if c.HighPriority {
			candHigh++
		}
		if c.OSOwned && !c.OSVerifyOK {
			candOSMod++
		}
		if !c.OSOwned {
			candUnowned++
			if (c.Mode & 0111) != 0 {
				candUnownedExec++
			}
		}
	}

	pct := func(x int) float64 {
		if total == 0 {
			return 0
		}
		return (float64(x) / float64(total)) * 100.0
	}

	osAny := osOnly + osPip + osNpm + osPipNpm
	pipAny := pipOnly + osPip + pipNpm + osPipNpm
	npmAny := npmOnly + osNpm + pipNpm + osPipNpm

	attributedAny := total - unclaimed

	fmt.Fprintf(os.Stderr, "\n=== Attribution Breakdown (scan dirs) ===\n")
	fmt.Fprintf(os.Stderr, "Provider:                 %s\n", provider.Name())
	fmt.Fprintf(os.Stderr, "Dirs:                     %s\n", strings.Join(scanDirs, ","))
	fmt.Fprintf(os.Stderr, "Total regular files:      %d\n", total)
	fmt.Fprintf(os.Stderr, "Attributed (any):         %d (%.2f%%)\n", attributedAny, pct(attributedAny))
	fmt.Fprintf(os.Stderr, "Unclaimed files:          %d (%.2f%%)\n", unclaimed, pct(unclaimed))
	fmt.Fprintf(os.Stderr, "Unclaimed executables:    %d\n", unclaimedExec)

	fmt.Fprintf(os.Stderr, "\n--- By source (any overlap) ---\n")
	fmt.Fprintf(os.Stderr, "OS-owned (any):           %d (%.2f%%)\n", osAny, pct(osAny))
	if ev != nil {
		fmt.Fprintf(os.Stderr, "pip-claimed (any):        %d (%.2f%%)\n", pipAny, pct(pipAny))
		fmt.Fprintf(os.Stderr, "npm-claimed (any):        %d (%.2f%%)\n", npmAny, pct(npmAny))
	} else {
		fmt.Fprintf(os.Stderr, "pip-claimed (any):        (evidence disabled)\n")
		fmt.Fprintf(os.Stderr, "npm-claimed (any):        (evidence disabled)\n")
	}

	fmt.Fprintf(os.Stderr, "\n--- Overlap matrix ---\n")
	fmt.Fprintf(os.Stderr, "OS only:                  %d (%.2f%%)\n", osOnly, pct(osOnly))
	fmt.Fprintf(os.Stderr, "pip only:                 %d (%.2f%%)\n", pipOnly, pct(pipOnly))
	fmt.Fprintf(os.Stderr, "npm only:                 %d (%.2f%%)\n", npmOnly, pct(npmOnly))
	fmt.Fprintf(os.Stderr, "OS + pip:                 %d (%.2f%%)\n", osPip, pct(osPip))
	fmt.Fprintf(os.Stderr, "OS + npm:                 %d (%.2f%%)\n", osNpm, pct(osNpm))
	fmt.Fprintf(os.Stderr, "pip + npm:                %d (%.2f%%)\n", pipNpm, pct(pipNpm))
	fmt.Fprintf(os.Stderr, "OS + pip + npm:           %d (%.2f%%)\n", osPipNpm, pct(osPipNpm))

	fmt.Fprintf(os.Stderr, "\n--- Candidate triage (binaries/artifacts only) ---\n")
	fmt.Fprintf(os.Stderr, "Candidate artifacts:      %d\n", candTotal)
	fmt.Fprintf(os.Stderr, "Unowned artifacts:        %d\n", candUnowned)
	fmt.Fprintf(os.Stderr, "Unowned executables:      %d\n", candUnownedExec)
	fmt.Fprintf(os.Stderr, "OS-modified artifacts:    %d\n", candOSMod)
	fmt.Fprintf(os.Stderr, "High priority artifacts:  %d\n", candHigh)
	fmt.Fprintf(os.Stderr, "=========================================\n\n")
}

func listUnclaimedExecutables(root string, scanDirs []string, owned map[string]bool, ev *EvidenceIndex) []string {
	pipClaimed := map[string]bool{}
	npmClaimed := map[string]bool{}
	if ev != nil {
		for path, refs := range ev.Files {
			for _, r := range refs {
				if strings.HasPrefix(r, "pkg:pypi/") {
					pipClaimed[path] = true
				} else if strings.HasPrefix(r, "pkg:npm/") {
					npmClaimed[path] = true
				}
			}
		}
	}

	skipDir := func(base string) bool {
		return base == "node_modules" || base == ".git" || base == ".cache" || base == "__pycache__"
	}

	var out []string
	seen := map[string]bool{}

	for _, d := range scanDirs {
		abs := joinRoot(root, d)
		_ = filepath.WalkDir(abs, func(path string, de os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if de.IsDir() {
				if skipDir(filepath.Base(path)) {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := de.Info()
			if err != nil {
				return nil
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			if (info.Mode() & 0111) == 0 {
				return nil
			}
			rel := toRelPath(root, path)
			if owned[rel] || pipClaimed[rel] || npmClaimed[rel] {
				return nil
			}
			if !seen[rel] {
				seen[rel] = true
				out = append(out, rel)
			}
			return nil
		})
	}

	sort.Strings(out)
	return out
}

func writeUnclaimedExecs(path string, execs []string) {
	if len(execs) == 0 {
		fmt.Fprintf(os.Stderr, "Unclaimed executables: 0\n")
		return
	}
	fmt.Fprintf(os.Stderr, "\n=== Unclaimed executables (%d) ===\n", len(execs))
	for _, p := range execs {
		fmt.Fprintln(os.Stderr, p)
	}
	fmt.Fprintf(os.Stderr, "=================================\n\n")

	if path == "" {
		return
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		fmt.Fprintf(os.Stderr, "WARN: failed to write %s: %v\n", path, err)
		return
	}
	for _, p := range execs {
		fmt.Fprintln(f, p)
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: failed to close %s: %v\n", path, err)
		_ = os.Remove(tmp)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		fmt.Fprintf(os.Stderr, "WARN: failed to rename %s: %v\n", path, err)
	}
}

type UnclaimedExecDetail struct {
	Path       string      `json:"path"`
	Type       string      `json:"type,omitempty"`
	Size       int64       `json:"size"`
	MTime      string      `json:"mtime"`
	SHA256     string      `json:"sha256,omitempty"`
	Shebang    string      `json:"shebang,omitempty"`
	GoVersion  string      `json:"goVersion,omitempty"`
	GoModule   string      `json:"goModule,omitempty"`
	HashLookup *HashLookup `json:"hashLookup,omitempty"`
}

func unclaimedExecDetails(root string, paths []string, doHashLookup bool, hashLookupURL string) []UnclaimedExecDetail {
	var out []UnclaimedExecDetail
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	for _, rel := range paths {
		abs := joinRoot(root, rel)
		st, err := os.Stat(abs)
		if err != nil {
			continue
		}
		d := UnclaimedExecDetail{
			Path:  rel,
			Size:  st.Size(),
			MTime: st.ModTime().UTC().Format(time.RFC3339Nano),
		}

		if isELF(abs) {
			d.Type = "elf"
		} else if isMachO(abs) {
			d.Type = "macho"
		} else {
			d.Type = "script-or-binary"
		}

		if sh := readShebang(abs); sh != "" {
			d.Shebang = sh
		}

		if sum, err := sha256File(abs); err == nil {
			d.SHA256 = sum
			if doHashLookup {
				hl, _ := circlHashLookup(ctx, hashLookupURL, sum)
				d.HashLookup = hl
			}
		}

		if bi, err := buildinfo.ReadFile(abs); err == nil && bi != nil {
			d.GoVersion = bi.GoVersion
			if bi.Main.Path != "" {
				if bi.Main.Version != "" {
					d.GoModule = bi.Main.Path + "@" + bi.Main.Version
				} else {
					d.GoModule = bi.Main.Path
				}
			}
		}

		out = append(out, d)
	}
	return out
}

func readShebang(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 256)
	n, _ := f.Read(buf)
	if n < 2 {
		return ""
	}
	line := string(buf[:n])
	if !strings.HasPrefix(line, "#!") {
		return ""
	}
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	return strings.TrimSpace(line)
}

func printUnclaimedExecDetails(dets []UnclaimedExecDetail) {
	if len(dets) == 0 {
		fmt.Fprintf(os.Stderr, "Unclaimed executables details: 0\n")
		return
	}
	fmt.Fprintf(os.Stderr, "\n=== Unclaimed executables details (%d) ===\n", len(dets))
	for _, d := range dets {
		fmt.Fprintf(os.Stderr, "%s\t%s\t%d\t%s\t%s\n", d.Path, d.Type, d.Size, d.MTime, d.SHA256)
		if d.Shebang != "" {
			fmt.Fprintf(os.Stderr, "  shebang: %s\n", d.Shebang)
		}
		if d.GoModule != "" || d.GoVersion != "" {
			fmt.Fprintf(os.Stderr, "  go: %s  module: %s\n", d.GoVersion, d.GoModule)
		}
		if d.HashLookup != nil && d.HashLookup.Found {
			fmt.Fprintf(os.Stderr, "  hashlookup: found sources=%s\n", strings.Join(d.HashLookup.Sources, ","))
		}
	}
	fmt.Fprintf(os.Stderr, "========================================\n\n")
}




/* ============================= Output Helpers ============================= */

func emitReport(root string, scanDirs []string, baseline time.Time, provider OSPackageProvider, cands []Candidate, npmComps []CdxComponent, npmEvComps []CdxComponent, npmEvDeps []CdxDependency, pipComps []CdxComponent) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(map[string]any{
		"root":           root,
		"scanned_dirs":   scanDirs,
		"baseline_mtime": baseline.UTC().Format(time.RFC3339Nano),
		"provider":       provider.Name(),
		"candidates":     cands,
		"npm_components": len(npmComps),
		"npm_evidence_components": len(npmEvComps),
		"npm_evidence_dependencies": len(npmEvDeps),
		"pip_components": len(pipComps),
	})
}

func emitJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func emitCycloneDX(
	ctx context.Context,
	root string,
	scanDirs []string,
	baseline time.Time,
	provider OSPackageProvider,
	osComps []OSComponent,
	cands []Candidate,
	npmComps []CdxComponent,
	pipComps []CdxComponent,
	deps []CdxDependency,
	ev *EvidenceIndex,
	evidenceOut string,
) {
	var components []CdxComponent

	for _, oc := range osComps {
		comp := CdxComponent{
			BomRef:  bomRefFor(oc.PURL, ""),
			Type:    "library",
			Name:    oc.Name,
			Version: oc.Version,
			PURL:    oc.PURL,
			Properties: []CdxProperty{
				{Name: "sbom:origin", Value: provider.Name()},
			},
		}
		for k, v := range oc.Meta {
			if strings.TrimSpace(v) != "" {
				comp.Properties = append(comp.Properties, CdxProperty{Name: k, Value: v})
			}
		}
		components = append(components, comp)
	}

	components = append(components, candidateToCdxComponents(cands)...)
	components = append(components, npmComps...)
	components = append(components, pipComps...)

	components = dedupComponentsByRef(components)

	bom := CdxBOM{
		BomFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: cdxSerialNumber(root, baseline),
		Version:      1,
		Metadata: &CdxMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			Tools: []CdxTool{
				{Vendor: toolVendor, Name: toolName, Version: toolVersion},
			},
			Component: &CdxComponent{
				Type: "container",
				Name: "scan-target",
				Properties: []CdxProperty{
					{Name: "scan:root", Value: root},
					{Name: "scan:dirs", Value: strings.Join(scanDirs, ",")},
					{Name: "scan:provider", Value: provider.Name()},
				},
			},
		},
		Components:   components,
		Dependencies: deps,
	}

	emitJSON(bom)

	if evidenceOut != "" && ev != nil {
		if err := writeEvidenceJSON(evidenceOut, ev); err != nil {
			fmt.Fprintf(os.Stderr, "WARN: failed to write evidence: %v\n", err)
		} else {
			fmt.Fprintf(os.Stderr, "Wrote evidence: %s\n", evidenceOut)
		}
	}
}

/* ============================= Dedupe helpers ============================= */

func dedupComponentsByRef(in []CdxComponent) []CdxComponent {
	seen := map[string]CdxComponent{}
	var out []CdxComponent
	for _, c := range in {
		ref := c.BomRef
		if ref == "" {
			sha := ""
			if len(c.Hashes) > 0 {
				sha = c.Hashes[0].Content
			}
			ref = bomRefFor(c.PURL, sha)
			c.BomRef = ref
		}
		if ref == "" {
			continue
		}
		if _, ok := seen[ref]; !ok {
			seen[ref] = c
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BomRef < out[j].BomRef })
	return out
}

func dedupDeps(in []CdxDependency) []CdxDependency {
	m := map[string]map[string]bool{}
	for _, d := range in {
		if d.Ref == "" {
			continue
		}
		if m[d.Ref] == nil {
			m[d.Ref] = map[string]bool{}
		}
		for _, dep := range d.Dependencies {
			if dep != "" {
				m[d.Ref][dep] = true
			}
		}
	}
	var out []CdxDependency
	for ref, set := range m {
		var lst []string
		for dep := range set {
			lst = append(lst, dep)
		}
		sort.Strings(lst)
		out = append(out, CdxDependency{Ref: ref, Dependencies: lst})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Ref < out[j].Ref })
	return out
}

/* ============================= File classification ============================= */

func classify(path string, info os.FileInfo) (string, bool) {
	mode := info.Mode()
	isExec := (mode&0111) != 0 && mode.IsRegular()
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".jar", ".war":
		return "jar", true
	case ".whl":
		return "whl", true
	case ".node":
		return "node", true
	case ".so", ".dylib":
		return "so", true
	case ".tgz", ".zip":
		return "archive", true
	case ".gz":
		if strings.HasSuffix(strings.ToLower(path), ".tar.gz") {
			return "archive", true
		}
	}
	if mode.IsRegular() {
		if isELF(path) {
			return "elf", true
		}
		if isMachO(path) {
			return "macho", true
		}
	}
	if isExec {
		return "exe", true
	}
	return "", false
}

func isELF(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	_, _ = io.ReadFull(f, hdr[:])
	return hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F'
}

func isMachO(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var hdr [4]byte
	_, _ = io.ReadFull(f, hdr[:])
	magic := binary.BigEndian.Uint32(hdr[:])
	switch magic {
	case 0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe:
		return true
	default:
		return false
	}
}

/* ============================= Misc helpers ============================= */

func estimateBaseline(root string, paths []string) time.Time {
	var times []time.Time
	for _, p := range paths {
		abs := joinRoot(root, p)
		st, err := os.Stat(abs)
		if err == nil {
			times = append(times, st.ModTime())
		}
	}
	if len(times) == 0 {
		return time.Now().Add(-30 * 24 * time.Hour)
	}
	sort.Slice(times, func(i, j int) bool { return times[i].Before(times[j]) })
	return times[len(times)/2]
}

func findFiles(root string, startDirs []string, filenames map[string]bool) []string {
	var out []string
	for _, d := range startDirs {
		abs := joinRoot(root, d)
		_ = filepath.WalkDir(abs, func(path string, de os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if de.IsDir() {
				base := filepath.Base(path)
				if base == "node_modules" || base == ".git" || base == ".cache" || base == "__pycache__" {
					return filepath.SkipDir
				}
				return nil
			}
			if filenames[strings.ToLower(de.Name())] {
				out = append(out, path)
			}
			return nil
		})
	}
	return out
}

func bomRefFor(purl, sha string) string {
	if purl != "" {
		return purl
	}
	if sha != "" {
		return "sha256:" + sha
	}
	return ""
}

func cdxSerialNumber(root string, baseline time.Time) string {
	h := sha256.Sum256([]byte(root + "|" + baseline.UTC().Format(time.RFC3339Nano)))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		uint32(b[0])<<24|uint32(b[1])<<16|uint32(b[2])<<8|uint32(b[3]),
		uint16(b[4])<<8|uint16(b[5]),
		uint16(b[6])<<8|uint16(b[7]),
		uint16(b[8])<<8|uint16(b[9]),
		b[10:16],
	)
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func runCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("%s %v failed: %w (out=%s)", name, args, err, string(out))
	}
	return out, nil
}

func runCmdAllowNonZero(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return out, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if status, ok := ee.Sys().(syscall.WaitStatus); ok && status.ExitStatus() != 0 {
			return out, nil
		}
	}
	return out, err
}

func runCmdStdoutOnly(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	// Keep environment, but allow caller to override via cmd.Env after creation if needed.
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func stripToLikelyJSON(b []byte) []byte {
	// Homebrew sometimes emits warnings/analytics text before JSON.
	// We defensively strip everything before the first '{' or '['.
	iObj := bytes.IndexByte(b, '{')
	iArr := bytes.IndexByte(b, '[')
	i := -1
	if iObj >= 0 && iArr >= 0 {
		if iObj < iArr {
			i = iObj
		} else {
			i = iArr
		}
	} else if iObj >= 0 {
		i = iObj
	} else if iArr >= 0 {
		i = iArr
	}
	if i > 0 {
		return b[i:]
	}
	return b
}




func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func chunkStrings(in []string, n int) [][]string {
	if n <= 0 {
		n = 50
	}
	var out [][]string
	for i := 0; i < len(in); i += n {
		j := i + n
		if j > len(in) {
			j = len(in)
		}
		out = append(out, in[i:j])
	}
	return out
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func joinRoot(root, rel string) string {
	if root == "/" {
		return rel
	}
	rel = strings.TrimPrefix(rel, "/")
	return filepath.Join(root, rel)
}

func toRelPath(root, abs string) string {
	if root == "/" {
		if strings.HasPrefix(abs, "/") {
			return abs
		}
		return "/" + abs
	}
	r := strings.TrimPrefix(abs, root)
	if r == "" {
		return "/"
	}
	if !strings.HasPrefix(r, "/") {
		r = "/" + r
	}
	return r
}

func detectOsReleaseID(root string) string {
	b, err := os.ReadFile(joinRoot(root, "/etc/os-release"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			v := strings.TrimSpace(strings.TrimPrefix(line, "ID="))
			v = strings.Trim(v, `"'`)
			return strings.ToLower(v)
		}
	}
	return ""
}

func urlQueryEscapeLite(s string) string {
	s = strings.ReplaceAll(s, " ", "%20")
	s = strings.ReplaceAll(s, "+", "%2B")
	s = strings.ReplaceAll(s, "&", "%26")
	return s
}

func recordHashURLBase64ToHex(b64 string) string {
	b64 = strings.TrimSpace(b64)
	if b64 == "" {
		return ""
	}
	dec, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(dec)
}
