// extract.go — extract-text: read an OpenRouter orpg.3 export, order messages
// by createdAt, unpack embedded output, drop reasoning, and write flat
// {type,text} objects.
package main

import (
   "encoding/json/jsontext"
   "encoding/json/v2"
   "flag"
   "fmt"
   "os"
   "slices"
   "strings"
   "time"
)

// extract unpacks wrapper text in every message part (one level), drops
// reasoning parts, and writes the flat result.
func extract(msgs []msg, outPath string) error {
   var out []textPart
   removed := 0
   keptMsgs := 0
   for _, m := range msgs {
      kept := false
      for _, p := range m.parts {
         parts, wrapped := splitExport(p.Text)
         if !wrapped {
            parts = []textPart{p}
         }
         for _, q := range parts {
            if wrapped && q.Type == "" {
               return fmt.Errorf("message %s: inner part has no type", m.key)
            }
            if isReasoningPart(q) {
               removed++
               continue
            }
            out = append(out, q)
            kept = true
         }
      }
      if kept {
         keptMsgs++
      }
   }
   fmt.Printf("Reasoning parts removed: %d\n", removed)
   if len(out) == 0 {
      return fmt.Errorf("no text left")
   }
   fmt.Printf("Kept %d message(s)\n", keptMsgs)

   finalBytes, err := json.Marshal(out)
   if err != nil {
      return fmt.Errorf("marshaling output: %w", err)
   }
   if err := os.WriteFile(outPath, finalBytes, 0o644); err != nil {
      return fmt.Errorf("writing output: %w", err)
   }
   fmt.Printf("Output: %d text object(s) from %d message(s), %d bytes\n",
      len(out), keptMsgs, len(finalBytes))
   fmt.Printf("Wrote %s\n", outPath)
   return nil
}

func isReasoningPart(p textPart) bool {
   t := strings.ToLower(p.Type)
   return t != "" && (strings.Contains(t, "reason") || strings.Contains(t, "think"))
}

func main() {
   inPath := flag.String("i", "", "input JSON file path (an OpenRouter export)")
   outPath := flag.String("o", "", "output JSON file path (compacted array of {type,text} objects)")
   flag.Parse()

   if *inPath == "" || *outPath == "" {
      fmt.Fprintln(os.Stderr, "usage: extract-text -i <input.json> -o <output.json>")
      flag.PrintDefaults()
      os.Exit(1)
   }

   msgs, err := readMsgs(*inPath)
   if err != nil {
      fmt.Fprintf(os.Stderr, "error: %v\n", err)
      os.Exit(1)
   }
   if err := extract(msgs, *outPath); err != nil {
      fmt.Fprintf(os.Stderr, "error: %v\n", err)
      os.Exit(1)
   }
}

func roleTextType(role string) string {
   if strings.EqualFold(role, "assistant") || strings.EqualFold(role, "model") {
      return "output_text"
   }
   return "input_text"
}

type export struct {
   Messages map[string]message `json:"messages"`
   Items    map[string]item    `json:"items"`
}

type item struct {
   Data itemData `json:"data"`
}

// Content stays raw: an item holds an array of parts, a bare string, or nothing.
type itemData struct {
   Content jsontext.Value `json:"content"`
}

type itemRef struct {
   ID string `json:"id"`
}

type message struct {
   Type      string    `json:"type"`
   CreatedAt string    `json:"createdAt"`
   Items     []itemRef `json:"items"`
}

type msg struct {
   key   string
   at    time.Time
   parts []textPart
}

// readMsgs reads the export and returns messages ordered by createdAt, with the
// id breaking timestamp ties.
func readMsgs(inPath string) ([]msg, error) {
   raw, err := os.ReadFile(inPath)
   if err != nil {
      return nil, fmt.Errorf("reading input: %w", err)
   }

   var ex export
   if err := json.Unmarshal(raw, &ex); err != nil {
      return nil, fmt.Errorf("parsing JSON: %w", err)
   }
   if len(ex.Messages) == 0 {
      return nil, fmt.Errorf("input has no messages")
   }
   fmt.Printf("Input: %d message(s), %d item(s), %d bytes\n",
      len(ex.Messages), len(ex.Items), len(raw))

   msgs := make([]msg, 0, len(ex.Messages))
   for id, m := range ex.Messages {
      if m.Type == "" {
         return nil, fmt.Errorf("message %q declares no type", id)
      }
      if m.CreatedAt == "" {
         return nil, fmt.Errorf("message %q has no createdAt", id)
      }
      at, err := time.Parse(time.RFC3339Nano, m.CreatedAt)
      if err != nil {
         return nil, fmt.Errorf("message %q createdAt %q: %w", id, m.CreatedAt, err)
      }

      var parts []textPart
      for _, ref := range m.Items {
         it, ok := ex.Items[ref.ID]
         if !ok {
            return nil, fmt.Errorf("message %q references missing item %q", id, ref.ID)
         }
         if len(it.Data.Content) == 0 {
            continue
         }
         var content []textPart
         if err := json.Unmarshal(it.Data.Content, &content); err != nil {
            var s string
            if err := json.Unmarshal(it.Data.Content, &s); err != nil {
               return nil, fmt.Errorf("item %q content: %w", ref.ID, err)
            }
            content = []textPart{{Text: s}}
         }
         for _, p := range content {
            if p.Text != "" {
               parts = append(parts, p)
            }
         }
      }
      msgs = append(msgs, msg{key: id, at: at, parts: parts})
   }

   slices.SortStableFunc(msgs, func(a, b msg) int {
      if c := a.at.Compare(b.at); c != 0 {
         return c
      }
      return strings.Compare(a.key, b.key)
   })
   return msgs, nil
}

// nestedEntry is one element of an embedded wrapper array: a flat {type,text}
// part or an OpenAI-style {role,content} message.
type nestedEntry struct {
   Type    string         `json:"type"`
   Text    *string        `json:"text"`
   Role    string         `json:"role"`
   Content jsontext.Value `json:"content"`
}

type textPart struct {
   Type string `json:"type,omitempty"`
   Text string `json:"text"`
}

// contentPart converts one content entry. Typed non-text parts (images, files)
// are skipped.
func contentPart(v any, defType string) ([]textPart, bool) {
   if s, ok := v.(string); ok {
      return []textPart{{Type: defType, Text: s}}, true
   }
   obj, ok := v.(map[string]any)
   if !ok {
      return nil, false
   }
   if tv, has := obj["text"]; has {
      text, ok := tv.(string)
      if !ok {
         return nil, false
      }
      typ := defType
      if tv, has := obj["type"]; has {
         s, ok := tv.(string)
         if !ok {
            return nil, false
         }
         if s != "" {
            typ = s
         }
      }
      return []textPart{{Type: typ, Text: text}}, true
   }
   if _, has := obj["type"]; has {
      return nil, true
   }
   return nil, false
}

// convertContent converts a nested message's content: a string, a content part
// object, or an array of those. Untyped text inherits the role's text type.
func convertContent(raw jsontext.Value, role string) ([]textPart, bool) {
   if len(raw) == 0 {
      return nil, true
   }
   var v any
   if err := json.Unmarshal(raw, &v); err != nil {
      return nil, false
   }
   defType := roleTextType(role)
   switch c := v.(type) {
   case nil:
      return nil, true
   case string:
      return []textPart{{Type: defType, Text: c}}, true
   case []any:
      parts := make([]textPart, 0, len(c))
      for _, e := range c {
         ps, ok := contentPart(e, defType)
         if !ok {
            return nil, false
         }
         parts = append(parts, ps...)
      }
      return parts, true
   default:
      return contentPart(v, defType)
   }
}

// parseExportArray parses a wrapper array. Nested message content is text only
// and is not scanned for another wrapper.
func parseExportArray(s jsontext.Value) ([]textPart, bool) {
   var entries []nestedEntry
   if err := json.Unmarshal(s, &entries); err != nil || len(entries) == 0 {
      return nil, false
   }
   parts := make([]textPart, 0, len(entries))
   for _, e := range entries {
      switch {
      case e.Text != nil:
         parts = append(parts, textPart{Type: e.Type, Text: *e.Text})
      case e.Role != "":
         ps, ok := convertContent(e.Content, e.Role)
         if !ok {
            return nil, false
         }
         parts = append(parts, ps...)
      default:
         return nil, false
      }
   }
   return parts, true
}

// splitExport reports whether s is, or contains, a supported wrapper and returns
// its parts. A wrapper is a non-empty JSON array of {type,text} parts or
// {role,content} messages, bare, JSON-string encoded, or surrounded by prose or
// a markdown fence.
func splitExport(s string) ([]textPart, bool) {
   if t := strings.TrimSpace(s); strings.HasPrefix(t, "\"") {
      var u string
      if err := json.Unmarshal([]byte(t), &u); err == nil {
         s = u
      }
   }
   for pos := 0; pos < len(s); {
      rel := strings.IndexByte(s[pos:], '[')
      if rel < 0 {
         break
      }
      start := pos + rel
      dec := jsontext.NewDecoder(strings.NewReader(s[start:]))
      if v, err := dec.ReadValue(); err == nil {
         if parts, ok := parseExportArray(v); ok {
            return parts, true
         }
      }
      pos = start + 1
   }
   return nil, false
}
