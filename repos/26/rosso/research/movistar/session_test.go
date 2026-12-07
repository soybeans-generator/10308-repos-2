package movistar

import (
   "context"
   "encoding/json"
   "os"
   "strings"
   "testing"
)

const tokenFile = "token.json"

// MOVISTAR_USER=you@example.com MOVISTAR_PASS=... go test -run TestLogin -v
func TestLogin(t *testing.T) {
   user, pass := os.Getenv("MOVISTAR_USER"), os.Getenv("MOVISTAR_PASS")
   if user == "" || pass == "" {
      t.Fatal("MOVISTAR_USER and MOVISTAR_PASS are required")
   }
   s, err := New("conf.json")
   if err != nil {
      t.Fatalf("conf/keys: %v", err)
   }
   a, err := s.Login(context.Background(), user, pass)
   if err != nil {
      t.Fatalf("login: %v", err)
   }
   // the 401 came from using the grant token; assert the elevation happened
   if amr, _ := claims(a.Token)["amr"].([]any); len(amr) == 0 || amr[0] != "delegation" {
      t.Fatalf("token not delegated (amr=%v): initData elevation did not happen", amr)
   }
   b, err := json.MarshalIndent(a, "", "  ")
   if err != nil {
      t.Fatal(err)
   }
   if err := os.WriteFile(tokenFile, b, 0o600); err != nil {
      t.Fatalf("write %s: %v", tokenFile, err)
   }
   t.Logf("account=%s profile=%s device=%s token=%d bytes -> %s",
      a.AccountNumber, a.Profile, a.DeviceID, len(a.Token), tokenFile)
}

// go test -run TestMPD -v   (uses token.json; logs in only if it is absent)
func TestMPD(t *testing.T) {
   s, err := New("conf.json")
   if err != nil {
      t.Fatalf("conf/keys: %v", err)
   }
   a := &Account{}
   if b, err := os.ReadFile(tokenFile); err == nil {
      if err := json.Unmarshal(b, a); err != nil {
         t.Fatalf("%s: %v", tokenFile, err)
      }
   }
   if a.Token == "" {
      user, pass := os.Getenv("MOVISTAR_USER"), os.Getenv("MOVISTAR_PASS")
      if user == "" || pass == "" {
         t.Fatalf("%s missing and no MOVISTAR_USER/MOVISTAR_PASS", tokenFile)
      }
      if a, err = s.Login(context.Background(), user, pass); err != nil {
         t.Fatalf("login: %v", err)
      }
   }
   s.Token, s.AccountNumber, s.Profile = a.Token, a.AccountNumber, a.Profile

   id := os.Getenv("MOVISTAR_ID")
   if id == "" {
      id = "536042"
   }
   mpd, tcdn, err := s.MPD(context.Background(), id)
   if err != nil {
      t.Fatalf("mpd %s: %v (rerun TestLogin if the token expired)", id, err)
   }
   if !strings.HasPrefix(mpd, "https://") || !strings.Contains(mpd, ".mpd") {
      t.Fatalf("not a manifest url: %q", mpd)
   }
   t.Logf("%s\n%s: %d bytes", mpd, tcdnHeader, len(tcdn))
}
