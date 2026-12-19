package main

import (
   "log"
   "os"

   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/movistar"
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
   email    maya.FlagString
   password maya.FlagString
   content  maya.FlagInt
   dash_id  maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/movistar/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "email", Value: &s.email, Needs: []string{"password"}},
      {Name: "password", Value: &s.password, Needs: []string{"email"}},
      {Name: "content", Value: &s.content},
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
   case s.email != "":
      return s.do_email_password()
   case s.content != 0:
      return s.do_content()
   case s.dash_id != "":
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "movistar")
}

func (s *settings) do_content() error {
   var (
      a movistar.Account
      l movistar.LoginResult
   )
   if err := maya.CacheDecode(&a, &l); err != nil {
      return err
   }
   t, err := movistar.Details(int(s.content))
   if err != nil {
      return err
   }
   tcdn, err := movistar.CdnToken(&a, &l)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{
      Url: t.Manifest, Headers: map[string]string{"x-tcdn-token": tcdn},
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, t)
}

func (s *settings) do_dash_id() error {
   var (
      l        movistar.LoginResult
      manifest maya.Manifest
      t        movistar.Track
   )
   if err := maya.CacheDecode(&l, &manifest, &t); err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device: string(s.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         auth, err := movistar.ContentToken(&l, &t)
         if err != nil {
            return nil, err
         }
         return movistar.License(auth, body)
      },
   })
}

func (s *settings) do_email_password() error {
   g, err := movistar.Login(string(s.email), string(s.password))
   if err != nil {
      return err
   }
   a, err := movistar.AccountInfo(g)
   if err != nil {
      return err
   }
   d, err := movistar.RegisterDevice(g)
   if err != nil {
      return err
   }
   l, err := movistar.InitData(g, d)
   if err != nil {
      return err
   }
   return maya.CacheEncode(a, l)
}
