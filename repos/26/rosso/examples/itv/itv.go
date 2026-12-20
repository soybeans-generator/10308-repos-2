package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/itv"
   "fmt"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(client).do(); err != nil {
      log.Fatal(err)
   }
}

type client struct {
   settings maya.FlagBool
   Widevine maya.FlagString
   address  maya.FlagString
   playlist maya.FlagString
   dash_id  maya.FlagString
}

func (*client) Cache() string {
   return "rosso/examples/itv/client"
}

func (c *client) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "address", Value: &c.address},
      {Name: "playlist", Value: &c.playlist},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(c.settings):
      return maya.CachePrint(c)
   case flags.IsSet(&c.Widevine):
      return maya.CacheEncode(c)
   case c.address != "":
      return c.do_address()
   case c.playlist != "":
      return c.do_playlist()
   case c.dash_id != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "itv")
}

func (c *client) do_address() error {
   titles, err := itv.FetchTitles(
      itv.ParseLegacyId(string(c.address)),
   )
   if err != nil {
      return err
   }
   for i, title := range titles {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(&title)
   }
   return nil
}

func (c *client) do_dash_id() error {
   var (
      manifest   maya.Manifest
      media_file itv.MediaFile
   )
   err := maya.CacheDecode(c, &manifest, &media_file)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: media_file.FetchKeyService,
   })
}

func (c *client) do_playlist() error {
   playlist, err := itv.FetchWidevine(string(c.playlist))
   if err != nil {
      return err
   }
   media_file, err := playlist.Get1080()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: media_file.Href}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, media_file)
}
