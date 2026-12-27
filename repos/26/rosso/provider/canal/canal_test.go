package canal

import (
   "fmt"
   "testing"
)

var tests = []struct {
   id  string
   url string
}{
   {
      url: "https://canalplus.com/cz/cs/filmy/balerina/h/43218471_52038",
   },
   {
      id:  "XT0kyelnPAOl3f-Bx7etkj_yX3nDHom_ymdCRK5A",
      url: "https://canalplus.cz/stream/series/fbi",
   },
   {
      id:  "cnygdzw_ntkhIekB6ruh9M2U-k6UQFjQ__DYJALw",
      url: "https://canalplus.cz/stream/series/silo",
   },
}

func Test(t *testing.T) {
   fmt.Println(tests)
}
