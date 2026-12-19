package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/kanopy"
   "log"
   "net/http"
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
   email    maya.FlagString
   password maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/kanopy/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "email", Value: &s.email, Needs: []string{"password"}},
      {Name: "password", Value: &s.password, Needs: []string{"email"}},
      {Name: "address", Value: &s.address},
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
   if s.email != "" {
      if s.password != "" {
         return s.do_email_password()
      }
   }
   if s.address != "" {
      return s.do_address()
   }
   if s.dash_id != "" {
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "kanopy")
}

func (s *settings) do_address() error {
   login := &kanopy.Login{}
   err := maya.CacheDecode(login)
   if err != nil {
      return err
   }
   video, err := kanopy.ParseVideo(string(s.address))
   if err != nil {
      return err
   }
   if video.VideoId == 0 {
      video, err = kanopy.GetVideo(login, video.Alias)
      if err != nil {
         return err
      }
   }
   memberships, err := kanopy.GetMemberships(login)
   if err != nil {
      return err
   }
   membership := &memberships[0]
   play, err := kanopy.CreatePlay(login, membership, video) // PLAY IS POISONED
   if err != nil {
      return err
   }
   manifest, err := play.GetDash()
   if err != nil {
      return err
   }
   maya_manifest := maya.Manifest{Url: manifest.Url}
   if err = maya_manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(membership, video)
}

func (s *settings) do_dash_id() error {
   login := &kanopy.Login{}
   membership := &kanopy.Membership{}
   video := &kanopy.Video{}
   err := maya.CacheDecode(login, membership, video)
   if err != nil {
      return err
   }
   play, err := kanopy.CreatePlay(login, membership, video) // PLAY IS POISONED
   if err != nil {
      return err
   }
   manifest, err := play.GetDash() // MANIFEST IS POISONED
   if err != nil {
      return err
   }
   maya_manifest := maya.Manifest{Url: manifest.Url}
   if err = maya_manifest.Fetch(); err != nil {
      return err
   }
   http.DefaultTransport = &kanopy.Transport{Base: http.DefaultTransport}
   return maya_manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device: string(s.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         return kanopy.CreateLicense(login, manifest, body)
      },
   })
}

func (s *settings) do_email_password() error {
   login, err := kanopy.LoginUser(string(s.email), string(s.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(login)
}
