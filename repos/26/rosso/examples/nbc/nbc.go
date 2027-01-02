package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/nbc"
   "log"
   "os"
)

var configs = []config{
   {Address: "https://nbc.com/saturday-night-live/video/december-19-timothee-chalamet/9000484438"},
   {Dash: "video/1080_7830k"},
   {Do: "address"},
   {Do: "dash"},
   {Widevine: "L3 MIRC Electronics Ltd. ONIDA - Android TV"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Address  string
   Dash     string
   Do       string
   Widevine string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("nbc write")
      log.Print("nbc read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("nbc.txt", configs)
   }
   err := maya.ConfigRead("nbc.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_address() error {
   name, err := nbc.GetName(c.Address)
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
   return maya.CacheWrite(&manifest)
}

func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: nbc.FetchWidevine,
      Device:  c.Widevine,
   })
}
