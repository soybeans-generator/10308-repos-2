package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/movistar"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Email: "!"},
   {Password: "!"},
   {Content: 1},
   {Dash: "!"},
   {Do: "email password"},
   {Do: "content"},
   {Do: "dash"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Widevine string
   Email    string
   Password string
   Content  int64
   Dash     string
   Do       string
}
