package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/plex"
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
}

func (*settings) Cache() string {
   return "rosso/examples/plex/settings"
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
      return maya.CachePrint(s)
   case flags.IsSet(&s.Widevine):
      return maya.CacheEncode(s)
   case s.address != "":
      return s.do_address()
   case s.dash_id != "":
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "plex")
}

func (s *settings) do_address() error {
   path, err := plex.ParsePath(string(s.address))
   if err != nil {
      return err
   }
   user, err := plex.CreateUser()
   if err != nil {
      return err
   }
   match, err := plex.GetMetadataMatches(path, user)
   if err != nil {
      return err
   }
   vod_metadata, err := plex.GetVodMetadata(&match.Metadata[0], user)
   if err != nil {
      return err
   }
   media, err := vod_metadata.GetDash()
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: media.GetManifest(user)}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, media, user)
}

func (s *settings) do_dash_id() error {
   var (
      manifest maya.Manifest
      media    plex.Media
      user     plex.User
   )
   err := maya.CacheDecode(&manifest, &media, &user)
   if err != nil {
      return err
   }
   license := func(body []byte) ([]byte, error) {
      return plex.AcquireWidevineLicense(&media, &user, body)
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: license,
   })
}
