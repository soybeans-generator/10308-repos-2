package main // examples/peacock/peacock.go

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/peacock"
   "log"
   "os"
   "path"
)

var configs = []config{
   {Do: "email password"},
   {Do: "token"},
   {Do: "address"},
   {Do: "dash"},
   {Email: "!"},
   {Password: "!"},
   {Widevine: "L3 MIRC Electronics Ltd. ONIDA - Android TV"},
}

func do_token() error {
   authResp := &peacock.OAuthAuthorize{}
   err := maya.CacheRead(authResp)
   if err != nil {
      return err
   }
   signIn := &peacock.SignInResponse{}
   err = maya.CacheRead(signIn)
   if err != nil {
      return err
   }
   token, err := peacock.ExchangeToken(authResp, signIn)
   if err != nil {
      return err
   }
   return maya.CacheWrite(token)
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Widevine string
   Email    string
   Password string
   Do       string
   Address  string
   Dash     string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("peacock write")
      log.Print("peacock read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("peacock.txt", configs)
   }
   err := maya.ConfigRead("peacock.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "token":
      return do_token()
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_address() error {
   token := &peacock.TokenResponse{}
   err := maya.CacheRead(token)
   if err != nil {
      return err
   }
   playout, err := peacock.PlayoutVod(token, path.Base(c.Address), "WIDEVINE")
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = playout.Fastly()
   if err != nil {
      return err
   }
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(playout)
}

func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var playout peacock.PlayoutVodResponse
   err = maya.CacheRead(&playout)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: playout.AcquireLicense,
      Device:  c.Widevine,
   })
}

func (c *config) do_email_password() error {
   signIn, cookie, err := peacock.SignIn(&peacock.SignInParams{
      RememberMe:     true,
      UserIdentifier: c.Email,
      Password:       c.Password,
   })
   if err != nil {
      return err
   }
   authResp, err := peacock.FetchOAuthAuthorize(cookie)
   if err != nil {
      return err
   }
   err = maya.CacheWrite(authResp)
   if err != nil {
      return err
   }
   return maya.CacheWrite(signIn)
}
