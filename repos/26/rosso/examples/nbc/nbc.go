package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/nbc"
   "log"
   "os"
)

var config = maya.Config{
   "address":  {"https://nbc.com/saturday-night-live/video/december-19-timothee-chalamet/9000484438"},
   "dash":     {"video/1080_7830k"},
   "do":       {"address", "dash"},
   "manifest": {"maya.Manifest.json"},
   "widevine": {"L3 MIRC ONIDA"},
}

func do(args []string) error {
   if len(args) == 0 {
      log.Print("nbc write")
      log.Print("nbc read")
      return nil
   }
   if args[0] == "write" {
      return config.Write("nbc.txt")
   }
   var err error
   config, err = maya.ConfigRead("nbc.txt")
   if err != nil {
      return err
   }
   switch config.Get("do") {
   case "address":
      return do_address()
   case "dash":
      return do_dash()
   }
   return nil
}

func do_address() error {
   name, err := nbc.GetName(config.Get("address"))
   if err != nil {
      return err
   }
   metadata, err := nbc.FetchMetadata(name)
   if err != nil {
      return err
   }
   stream, err := metadata.FetchStream()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: stream.GetManifest()}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   return maya.CacheWrite(config.Get("manifest"), &manifest)
}

func do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(config.Get("manifest"), &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(config.Get("dash"), &maya.Options{
      Device:  config.Get("widevine"),
      Drm:     maya.DrmWidevine,
      License: nbc.FetchWidevine,
   })
}

func main() {
   log.SetFlags(log.Ltime)
   err := do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}
