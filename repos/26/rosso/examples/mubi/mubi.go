package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/mubi"
   "fmt"
   "log"
   "os"
   "path"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(settings).do(); err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings  maya.FlagBool
   Widevine  maya.FlagString
   address   maya.FlagString
   dash_id   maya.FlagString
   link_code maya.FlagBool
   mubi_id   maya.FlagInt
   season    maya.FlagInt
   session   maya.FlagBool
}

func (*settings) Cache() string {
   return "rosso/examples/mubi/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "link-code", Value: &s.link_code},
      {Name: "session", Value: &s.session},
      {Name: "address", Value: &s.address, Usage: "film or series URL"},
      {Name: "season", Value: &s.season, Needs: []string{"address"}},
      {Name: "mubi-id", Value: &s.mubi_id},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if s.settings {
      return maya.CachePrint(s)
   }
   if flags.IsSet(&s.Widevine) {
      return maya.CacheEncode(s)
   }
   if s.link_code {
      return s.do_link_code()
   }
   if s.session {
      return s.do_session()
   }
   if s.address != "" {
      if s.season >= 1 {
         return s.do_address_season()
      }
      return s.do_address()
   }
   if s.mubi_id >= 1 {
      return s.do_mubi()
   }
   if s.dash_id != "" {
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "mubi")
}

func (s *settings) do_address() error {
   slug := path.Base(string(s.address))
   film, err := mubi.FetchFilm(slug)
   if err != nil {
      return err
   }
   fmt.Println(film)
   return nil
}

func (s *settings) do_address_season() error {
   slug := path.Base(string(s.address))
   episodes, err := mubi.FetchEpisodes(slug, int(s.season))
   if err != nil {
      return err
   }
   for i, episode := range episodes {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(episode)
   }
   return nil
}

func (s *settings) do_dash_id() error {
   var (
      manifest maya.Manifest
      session  mubi.Session
   )
   err := maya.CacheDecode(&manifest, &session)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: session.FetchWidevine,
   })
}

func (s *settings) do_link_code() error {
   link_code, err := mubi.FetchLinkCode()
   if err != nil {
      return err
   }
   fmt.Println(link_code)
   return maya.CacheEncode(link_code)
}

func (s *settings) do_mubi() error {
   var session mubi.Session
   err := maya.CacheDecode(&session)
   if err != nil {
      return err
   }
   err = session.FetchViewing(int(s.mubi_id))
   if err != nil {
      return err
   }
   secure_url, err := session.FetchSecureUrl(int(s.mubi_id))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: secure_url.GetManifest()}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (s *settings) do_session() error {
   var link_code mubi.LinkCode
   err := maya.CacheDecode(&link_code)
   if err != nil {
      return err
   }
   session, err := link_code.FetchSession()
   if err != nil {
      return err
   }
   return maya.CacheEncode(session)
}
