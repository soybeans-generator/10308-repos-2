package movistar

import (
   "os"
   "testing"
)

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
   tok, err := s.Login(user, pass)
   if err != nil {
      t.Fatalf("login: %v", err)
   }
   if len(tok) < 100 {
      t.Errorf("token looks truncated: %d bytes", len(tok))
   }
   if s.AccountID == "" {
      t.Fatal("no accountId in token")
   }
   t.Logf("accountId=%s token=%d bytes", s.AccountID, len(tok))
}
