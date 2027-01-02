package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/molotov"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Username: "!"},
   {Password: "!"},
   {Code: "!"},
   {Asset: "!"},
   {Dash: "!"},
   {Do: "username password"},
   {Do: "code"},
   {Do: "asset"},
   {Do: "dash"},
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
   Username string
   Password string
   Code     string
   Asset    string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("molotov write")
      log.Print("molotov read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("molotov.txt", configs)
   }
   err := maya.ConfigRead("molotov.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "username password":
      return c.do_username_password()
   case "code":
      return c.do_code()
   case "asset":
      return c.do_asset()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_asset() error {
   var signin molotov.SigninResponse
   err := maya.CacheRead(&signin)
   if err != nil {
      return err
   }
   asset, err := signin.GetAsset(c.Asset)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: asset.Stream.URL}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(asset)
   if err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}

func (c *config) do_code() error {
   var signin molotov.SigninResponse
   err := maya.CacheRead(&signin)
   if err != nil {
      return err
   }
   signin2, err := signin.VerifyMFA(c.Code)
   if err != nil {
      return err
   }
   return maya.CacheWrite(signin2)
}

func (c *config) do_dash() error {
   var asset molotov.AssetResponse
   err := maya.CacheRead(&asset)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   err = maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: asset.GetLicense,
      Device:  c.Widevine,
   })
}

func (c *config) do_username_password() error {
   signin, err := molotov.Signin(c.Username, c.Password)
   if err != nil {
      return err
   }
   if signin.Token != "" {
      log.Printf("MFA required (%v): run with -code <emailed code>", signin.Type)
   }
   return maya.CacheWrite(signin)
}
