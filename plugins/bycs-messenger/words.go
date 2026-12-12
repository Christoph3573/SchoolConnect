package bycsmessenger

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"

	coreerrors "schoolconnect/internal/core/errors"
)

// passphrase_pool.json ist die Wortliste des ByCS-4-Wort-Schlüssels aus dem
// Web-Client (src/passphrase_pool.json im Element-Bundle). Alle vier Spalten
// im Dialog nutzen dieselbe Liste; jedes Wort darf nur einmal vorkommen.
//
//go:embed passphrase_pool.json
var passphrasePoolJSON []byte

var (
	passphraseWordsOnce sync.Once
	passphraseWords     []string
	passphraseWordsErr  error
)

func passphraseWordList() ([]string, error) {
	passphraseWordsOnce.Do(func() {
		var pool struct {
			Words []string `json:"J"`
		}
		if err := json.Unmarshal(passphrasePoolJSON, &pool); err != nil {
			passphraseWordsErr = fmt.Errorf("passphrase_pool.json: %w", err)
			return
		}
		if len(pool.Words) == 0 {
			passphraseWordsErr = fmt.Errorf("passphrase_pool.json: leere Wortliste")
			return
		}
		passphraseWords = pool.Words
	})
	return passphraseWords, passphraseWordsErr
}

// wortliste liefert die Wörter des 4-Wort-Schlüssels (optional je Spalte,
// nach Wortanfang und Länge gefiltert), damit der Schlüssel ohne Tippfehler
// exakt zusammengestellt werden kann.
func (p *Plugin) wortliste(ctx context.Context, args map[string]string) (any, error) {
	if _, err := requireTenant(ctx); err != nil {
		return nil, err
	}
	words, err := passphraseWordList()
	if err != nil {
		return nil, coreerrors.Wrap(coreerrors.CodeInternal, pluginID, "wortliste nicht lesbar", err)
	}

	out := map[string]any{}
	if raw := strings.TrimSpace(args["spalte"]); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 4 {
			return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, `"spalte" muss 1–4 sein`)
		}
		out["spalte"] = n
	}

	prefix := strings.TrimSpace(firstNonEmpty(args["praefix"], args["prefix"], args["wort"], args["suche"], args["q"], args["anfang"]))
	if prefix != "" {
		out["praefix"] = prefix
	}
	lowerPrefix := strings.ToLower(prefix)

	length := 0
	if raw := strings.TrimSpace(firstNonEmpty(args["laenge"], args["länge"], args["length"], args["len"], args["zeichen"])); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return nil, coreerrors.New(coreerrors.CodeBadRequest, pluginID, `"laenge" muss eine positive Zahl sein`)
		}
		length = n
		out["laenge"] = n
	}

	filtered := make([]string, 0, len(words))
	for _, w := range words {
		if lowerPrefix != "" && !strings.HasPrefix(strings.ToLower(w), lowerPrefix) {
			continue
		}
		if length > 0 && len([]rune(w)) != length {
			continue
		}
		filtered = append(filtered, w)
	}

	out["count"] = len(filtered)
	out["woerter"] = filtered
	return out, nil
}
