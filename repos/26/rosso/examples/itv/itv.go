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
   if err := new(settings).do(); err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings maya.FlagBool
   Widevine maya.FlagString
   address  maya.FlagString
   dash_id  maya.FlagString
   playlist maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/itv/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "address", Value: &s.address},
      {Name: "playlist", Value: &s.playlist},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(s.settings):
      return maya.CachePrint(s)
   case flags.IsSet(&s.Widevine):
      return maya.CacheEncode(s)
   case s.address != "":
      return s.do_address()
   case s.playlist != "":
      return s.do_playlist()
   case s.dash_id != "":
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "itv")
}

func (s *settings) do_address() error {
   titles, err := itv.FetchTitles(
      itv.ParseLegacyId(string(s.address)),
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

func (s *settings) do_dash_id() error {
   var (
      manifest   maya.Manifest
      media_file itv.MediaFile
   )
   err := maya.CacheDecode(&manifest, &media_file)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: media_file.FetchKeyService,
   })
}

func (s *settings) do_playlist() error {
   playlist, err := itv.FetchWidevine(string(s.playlist))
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
