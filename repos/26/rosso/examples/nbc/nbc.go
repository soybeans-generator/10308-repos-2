package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/nbc"
   "log"
   "os"
)

func do(args []string) error {
   if len(args) == 0 {
      log.Print("nbc write")
      log.Print("nbc read")
      return nil
   }
   config := maya.Config{
      "address":  {"https://nbc.com/saturday-night-live/video/december-19-timothee-chalamet/9000484438"},
      "dash":     {"video/1080_7830k"},
      "do":       {"address", "dash"},
      "widevine": {"L3 MIRC ONIDA"},
   }
   if args[0] == "write" {
      return config.Write("nbc.txt")
   }
   config, err := maya.ConfigRead("nbc.txt")
   if err != nil {
      return err
   }
   switch config.Get("do") {
   case "address":
      return do_address(config)
   case "dash":
      return do_dash(config)
   }
   return nil
}

func do_address(config maya.Config) error {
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
   return maya.CacheWrite("maya/Manifest.json", manifest)
}

func do_dash(config maya.Config) error {
   var manifest maya.Manifest
   err := maya.CacheRead("maya/Manifest.json", &manifest)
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
