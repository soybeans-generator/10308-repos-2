package main // examples/peacock/peacock.go

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/peacock"
   "log"
   "os"
   "path"
)

type config struct {
   Widevine string
   Email    string
   Password string
   Do       string
   Address  string
   Dash     string
}
