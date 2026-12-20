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
   if err := new(client).do(); err != nil {
      log.Fatal(err)
   }
}

type client struct {
   settings maya.FlagBool
   Widevine maya.FlagString
   email    maya.FlagString
   password maya.FlagString
   token    maya.FlagBool
   address  maya.FlagString
   dash_id  maya.FlagString
}

func (*client) Cache() string {
   return "rosso/examples/peacock/client"
}

func (c *client) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &c.settings},
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "email", Value: &c.email, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"email"}},
      {Name: "token", Value: &c.token},
      {Name: "address", Value: &c.address},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if bool(c.settings) {
      return maya.CachePrint(c)
   }
   if flags.IsSet(&c.Widevine) {
      return maya.CacheEncode(c)
   }
   if c.email != "" {
      if c.password != "" {
         return c.do_email_password()
      }
   }
   if flags.IsSet(&c.token) {
      return do_token()
   }
   if c.address != "" {
      return c.do_address()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "peacock")
}

func (c *client) do_address() error {
   var token peacock.TokenResponse
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }
   contentID := path.Base(string(c.address))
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

func (c *client) do_dash_id() error {
   var (
      manifest maya.Manifest
      playout  peacock.PlayoutVodResponse
   )
   if err := maya.CacheDecode(&manifest, &playout, c); err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: playout.AcquireLicense,
   })
}

func (c *client) do_email_password() error {
   signIn, cookie, err := peacock.SignIn(&peacock.SignInParams{
      UserIdentifier: string(c.email),
      Password:       string(c.password),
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
