package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/tubi"
   "log"
   "os"
)

type config struct {
   PlayReady string
   Content   int64
   Hls       int64
}
