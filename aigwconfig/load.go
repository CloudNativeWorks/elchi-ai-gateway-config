package aigwconfig

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// ErrEmptyConfigDir reports that the directory holds no config documents (or
// does not exist yet). Callers treat it as "nothing to apply", not a failure:
// elchi-client may remove and recreate conf.d during a full-sync push, and the
// supervisor must keep the last-good config through that window — the same
// contract elchi-shield's loader honors.
var ErrEmptyConfigDir = errors.New("config: empty config directory")

// supportedExts are the file extensions the loader parses. Everything else —
// notably elchi-client's ".tmp" staging files — is ignored, which is what
// makes the courier's write-then-rename protocol atomic from our perspective.
var supportedExts = map[string]bool{
	".yaml": true,
	".yml":  true,
	".json": true, // YAML 1.2 is a JSON superset; one strict decode path serves both
}

// File is one conf.d file: its name (the source reported in errors and
// Merged.Sources) and its bytes.
type File struct {
	Name string
	Data []byte
}

// Load reads every supported file in dir, validates each document and the
// merged whole, and returns the effective configuration. All problems across
// all files are aggregated into one error so an operator fixes everything in
// one pass. A missing or empty directory returns ErrEmptyConfigDir.
func Load(dir string) (*Merged, error) {
	files, loose, err := readDir(dir)
	if err != nil {
		return nil, err
	}
	m, err := LoadFiles(files)
	if err != nil {
		return nil, err
	}
	m.looseFiles = loose
	return m, nil
}

// LoadFiles parses and validates an in-memory file set exactly the way Load
// treats a conf.d directory: files are taken in name order, names that are
// dotfiles or lack a supported extension are ignored, and an empty set
// returns ErrEmptyConfigDir. elchi-backend validates the very bytes it is
// about to push with it, so the edge and the control plane can never
// disagree on what is valid.
func LoadFiles(files []File) (*Merged, error) {
	sorted := slices.Clone(files)
	slices.SortFunc(sorted, func(a, b File) int { return strings.Compare(a.Name, b.Name) })

	var docs []Document
	var sources []string
	var errs []error
	for _, f := range sorted {
		if !considered(f.Name) {
			continue
		}
		fileDocs, err := parse(f.Data)
		if err != nil {
			errs = append(errs, fmt.Errorf("config: parse %s: %w", f.Name, err))
			continue
		}
		for _, d := range fileDocs {
			docs = append(docs, d)
			sources = append(sources, f.Name)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	if len(docs) == 0 {
		return nil, ErrEmptyConfigDir
	}

	for i := range docs {
		if err := docs[i].validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sources[i], err))
		}
	}

	merged := merge(docs, sources)
	if err := merged.validate(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return merged, nil
}

// considered reports whether a file name is part of the config set.
func considered(name string) bool {
	base := filepath.Base(name)
	return !strings.HasPrefix(base, ".") && supportedExts[filepath.Ext(base)]
}

// readDir reads every considered file in dir (sorted by name, the load
// order contract). A file that vanishes between listing and reading is
// skipped (rename-in-progress window); files readable beyond their owner are
// reported as loose.
func readDir(dir string) (files []File, looseFiles []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil, nil
		}
		return nil, nil, fmt.Errorf("config: read dir %s: %w", dir, err)
	}

	var errs []error
	for _, e := range entries {
		if e.IsDir() || !considered(e.Name()) {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			if os.IsNotExist(readErr) {
				continue
			}
			errs = append(errs, fmt.Errorf("config: read %s: %w", path, readErr))
			continue
		}
		// Envoy's user is in the elchi group (it needs the UDS), so a
		// group-readable conf.d file hands every provider key to Envoy.
		if info, statErr := e.Info(); statErr == nil && info.Mode().Perm()&0o077 != 0 {
			looseFiles = append(looseFiles, path)
		}
		files = append(files, File{Name: path, Data: raw})
	}
	if len(errs) > 0 {
		return nil, nil, errors.Join(errs...)
	}
	return files, looseFiles, nil
}

// parse decodes one file's bytes into its documents. Decoding is strict
// (unknown fields rejected) so schema typos fail loudly instead of being
// silently dropped, and multi-document YAML streams (--- separated) are
// supported. Empty documents are skipped.
func parse(raw []byte) ([]Document, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var docs []Document
	for {
		var node yaml.Node
		if err := dec.Decode(&node); err != nil {
			if errors.Is(err, io.EOF) {
				return docs, nil
			}
			return nil, err
		}
		if node.Kind == 0 || node.IsZero() {
			continue
		}
		var d Document
		if err := decodeStrict(&node, &d); err != nil {
			return nil, err
		}
		docs = append(docs, d)
	}
}

// decodeStrict re-decodes a parsed node into a Document with KnownFields
// enforcement. yaml.Node.Decode does not honor the decoder's KnownFields
// setting, so we round-trip through an encoder to keep strictness.
func decodeStrict(node *yaml.Node, out *Document) error {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	if err := enc.Encode(node); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	dec := yaml.NewDecoder(&buf)
	dec.KnownFields(true)
	return dec.Decode(out)
}

// merge concatenates all documents in load order. Uniqueness constraints on
// the result are enforced by Merged.validate, so cross-file duplicates are
// reported with the same wording as intra-file ones. Hosts are lower-cased
// here so matching and uniqueness are case-insensitive, like Envoy's.
func merge(docs []Document, sources []string) *Merged {
	m := &Merged{}
	seenSource := make(map[string]bool, len(sources))
	for i := range docs {
		m.Providers = append(m.Providers, docs[i].Spec.Providers...)
		for _, g := range docs[i].Spec.Gateways {
			if len(g.Hosts) > 0 {
				hosts := make([]string, len(g.Hosts))
				for j, h := range g.Hosts {
					hosts[j] = strings.ToLower(h)
				}
				g.Hosts = hosts
			}
			m.Gateways = append(m.Gateways, g)
		}
		m.Limits = append(m.Limits, docs[i].Spec.Limits...)
		m.Consumers = append(m.Consumers, docs[i].Spec.Consumers...)
		m.Pricing = append(m.Pricing, docs[i].Spec.Pricing...)
		if sp := docs[i].Spec.Sensitive; sp != nil {
			if m.Sensitive == nil {
				m.Sensitive = sp
			}
			m.sensitiveFiles = append(m.sensitiveFiles, sources[i])
		}
		m.MCPServers = append(m.MCPServers, docs[i].Spec.MCPServers...)
		if mc := docs[i].Spec.MCP; mc != nil {
			if m.mcpFiles == nil {
				m.MCPSessionSeed = mc.SessionSeed
			}
			m.mcpFiles = append(m.mcpFiles, sources[i])
		}
		if c := docs[i].Spec.Capture; c != nil {
			for _, r := range c.Recipients {
				if !slices.Contains(m.Recipients, r) {
					m.Recipients = append(m.Recipients, r)
				}
			}
		}
		if !seenSource[sources[i]] {
			seenSource[sources[i]] = true
			m.Sources = append(m.Sources, sources[i])
		}
	}
	return m
}
