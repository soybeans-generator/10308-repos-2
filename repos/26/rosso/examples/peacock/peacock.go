package main // examples/peacock/peacock.go

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/peacock"
   "log"
   "os"
   "path"
)

func do_token() error {
   var (
      authResp peacock.OAuthAuthorize
      signIn   peacock.SignInResponse
   )
   err := maya.CacheDecode(&authResp, &signIn)
   if err != nil {
      return err
   }
   token, err := peacock.ExchangeToken(&authResp, &signIn)
   if err != nil {
      return err
   }
   return maya.CacheEncode(token)
}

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
   email    maya.FlagString
   password maya.FlagString
   token    maya.FlagBool
}

func (*settings) Cache() string {
   return "rosso/examples/peacock/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "email", Value: &s.email, Needs: []string{"password"}},
      {Name: "password", Value: &s.password, Needs: []string{"email"}},
      {Name: "token", Value: &s.token},
      {Name: "address", Value: &s.address},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if bool(s.settings) {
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
   if flags.IsSet(&s.token) {
      return do_token()
   }
   if s.address != "" {
      return s.do_address()
   }
   if s.dash_id != "" {
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "peacock")
}

func (s *settings) do_address() error {
   var token peacock.TokenResponse
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }
   contentID := path.Base(string(s.address))
   playout, err := peacock.PlayoutVod(&token, contentID, "WIDEVINE")
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = playout.Fastly()
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, playout)
}

func (s *settings) do_dash_id() error {
   var (
      manifest maya.Manifest
      playout  peacock.PlayoutVodResponse
   )
   if err := maya.CacheDecode(&manifest, &playout, s); err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: playout.AcquireLicense,
   })
}

func (s *settings) do_email_password() error {
   signIn, cookie, err := peacock.SignIn(&peacock.SignInParams{
      UserIdentifier: string(s.email),
      Password:       string(s.password),
      RememberMe:     true,
   })
   if err != nil {
      return err
   }
   authResp, err := peacock.FetchOAuthAuthorize(cookie)
   if err != nil {
      return err
   }
   return maya.CacheEncode(authResp, signIn)
}
