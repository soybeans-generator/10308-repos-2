package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/paramount"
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
   settings  maya.FlagBool
   App       maya.FlagString
   ContentId maya.FlagString
   PlayReady maya.FlagString
   cookie    maya.FlagBool
   dash_id   maya.FlagString
   password  maya.FlagString
   username  maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/paramount/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "app", Value: &s.App, Usage: paramount.AppIds()},
      {Name: "playReady-folder", Value: &s.PlayReady},
      {Name: "username", Value: &s.username, Needs: []string{"password"}},
      {Name: "password", Value: &s.password, Needs: []string{"username"}},
      {Name: "content-id", Value: &s.ContentId},
      {Name: "dash-id", Value: &s.dash_id},
      {Name: "use-cookie", Value: &s.cookie, Needs: []string{"content-id", "dash-id"}},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if s.settings {
      return maya.CachePrint(s)
   }
   if flags.IsSet(&s.App) {
      return maya.CacheEncode(s)
   }
   if flags.IsSet(&s.PlayReady) {
      return maya.CacheEncode(s)
   }
   if s.username != "" {
      if s.password != "" {
         return s.do_username_password()
      }
   }
   if flags.IsSet(&s.ContentId) {
      return s.do_content_id()
   }
   if s.dash_id != "" {
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "paramount")
}

func (s *settings) do_content_id() error {
   err := maya.CacheEncode(s)
   if err != nil {
      return err
   }
   app, err := paramount.GetApp(string(s.App))
   if err != nil {
      return err
   }
   var cbs_com *paramount.Cookie
   if s.cookie {
      cbs_com = &paramount.Cookie{}
      err = maya.CacheDecode(cbs_com)
      if err != nil {
         return err
      }
   }
   session, err := app.FetchStreamingUrl(string(s.ContentId), cbs_com)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: session.StreamingUrl}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (s *settings) do_dash_id() error {
   // 1. manifest
   var manifest maya.Manifest
   err := maya.CacheDecode(&manifest)
   if err != nil {
      return err
   }
   // 2. app
   app, err := paramount.GetApp(string(s.App))
   if err != nil {
      return err
   }
   // 3. cookie
   var cbs_com *paramount.Cookie
   if s.cookie {
      cbs_com = &paramount.Cookie{}
      err = maya.CacheDecode(cbs_com)
      if err != nil {
         return err
      }
   }
   // 4. session
   session, err := app.FetchPlayReady(string(s.ContentId), cbs_com)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: session.Fetch,
   })
}

func (s *settings) do_username_password() error {
   app, err := paramount.GetApp(string(s.App))
   if err != nil {
      return err
   }
   cbs_com, err := app.FetchCbsCom(string(s.username), string(s.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(cbs_com)
}
