package movistar

import (
   "os"
   "strings"
   "testing"
)

// go test -v -run TestMPD
func TestMPD(t *testing.T) {
   s := loginSession(t)
   id := os.Getenv("MOVISTAR_ID")
   if id == "" {
      id = "536042"
   }
   mpd, tcdn, err := s.MPD(id)
   if err != nil {
      t.Fatalf("mpd %s: %v", id, err)
   }
   if !strings.HasPrefix(mpd, "https://") || !strings.Contains(mpd, ".mpd") {
      t.Fatalf("not a manifest url: %q", mpd)
   }
   t.Logf("%s\nx-tcdn-token: %d bytes", mpd, len(tcdn))
}

// loginSession logs in and returns a session ready for MPD/License. Each test
// logs in for itself: the token's ip claim is fixed at login, and every run
// leaves from a different address.
func loginSession(t *testing.T) *Session {
   t.Helper()
   user, pass := os.Getenv("MOVISTAR_USER"), os.Getenv("MOVISTAR_PASS")
   if user == "" || pass == "" {
      t.Fatal("MOVISTAR_USER and MOVISTAR_PASS are required")
   }
   s, err := New("conf.json")
   if err != nil {
      t.Fatalf("conf/keys: %v", err)
   }
   a, err := s.Login(user, pass)
   if err != nil {
      t.Fatalf("login: %v", err)
   }
   t.Logf("account=%s profile=%s device=%s ip=%v",
      a.AccountNumber, a.Profile, a.DeviceID, claims(a.Token)["ip"])
   return s
}
