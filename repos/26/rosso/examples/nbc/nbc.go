package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/nbc"
   "log"
   "os"
)

var manifest = maya.Cache[maya.Manifest]{
   Name: "rosso/examples/nbc/manifest",
}

var widevine_folder = maya.Cache[maya.FlagString]{
   Name: "rosso/examples/nbc/widevine-folder",
}

func main() {
   log.SetFlags(log.Ltime)
   if err := new(client).do(); err != nil {
      log.Fatal(err)
   }
}

type client struct {
   address maya.FlagString
   dash_id maya.FlagString
}

func (c *client) do() error {
   flags := maya.FlagSet{
      {Name: "widevine-folder", Value: &widevine_folder.Value},
      {Name: "address", Value: &c.address},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&widevine_folder.Value) {
      if widevine_folder.Value != "" {
         return widevine_folder.Write()
      }
      return widevine_folder.Print()
   }
   if c.address != "" {
      return c.do_address()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "nbc")
}

func (c *client) do_address() error {
   name, err := nbc.GetName(string(c.address))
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
   manifest.Value = maya.Manifest{Url: stream.GetManifest()}
   if err = manifest.Value.DashList(); err != nil {
      return err
   }
   return manifest.Write()
}

func (c *client) do_dash_id() error {
   if err := manifest.Read(); err != nil {
      return err
   }
   if err := widevine_folder.Read(); err != nil {
      return err
   }
   return manifest.Value.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(widevine_folder.Value),
      Drm:     maya.DrmWidevine,
      License: nbc.FetchWidevine,
   })
}
