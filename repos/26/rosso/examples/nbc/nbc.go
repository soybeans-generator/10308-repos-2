package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/nbc"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(settings).do()
   if err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings maya.FlagBool
   Widevine maya.FlagString
   address  maya.FlagString
   dash_id  maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/nbc/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "address", Value: &s.address},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(s.settings):
      return s.do_settings()
   case flags.IsSet(&s.Widevine):
      return maya.CacheEncode(s)
   case s.address != "":
      return s.do_address()
   case s.dash_id != "":
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "nbc")
}

func (s *settings) do_address() error {
   name, err := nbc.GetName(string(s.address))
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
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (s *settings) do_dash_id() error {
   var manifest maya.Manifest
   if err := maya.CacheDecode(&manifest, s); err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: nbc.FetchWidevine,
   })
}

func (s *settings) do_settings() error {
   data, err := maya.CacheRead(s)
   if err != nil {
      return err
   }
   os.Stdout.Write(data)
   return nil
}
