package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/molotov"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(client).do()
   if err != nil {
      log.Fatal(err)
   }
}

type client struct {
   Widevine maya.FlagString
   asset_id maya.FlagString
   cache    maya.Cache
   code     maya.FlagString
   dash_id  maya.FlagString
   username maya.FlagString
   password maya.FlagString
}

func (*client) Cache() string {
   return "/rosso/examples/molotov/client"
}

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := maya.CacheDecode(c); err != nil {
      if !os.IsNotExist(err) {
         return err
      }
   }
   flags := maya.FlagSet{
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "username", Value: &c.username, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"username"}},
      {Name: "code", Value: &c.code},
      {Name: "asset-id", Value: &c.asset_id},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.Widevine) {
      return maya.CacheEncode(c)
   }
   if c.username != "" {
      if c.password != "" {
         return c.do_username_password()
      }
   }
   if c.code != "" {
      return c.do_mfa()
   }
   if c.asset_id != "" {
      return c.do_asset_id()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "molotov")
}

func (c *client) do_asset_id() error {
   var signin molotov.SigninResponse
   err := maya.CacheDecode(&signin)
   if err != nil {
      return err
   }
   asset, err := signin.GetAsset(string(c.asset_id))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: asset.Stream.URL}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(asset, &manifest)
}

func (c *client) do_dash_id() error {
   var (
      asset    molotov.AssetResponse
      manifest maya.Manifest
   )
   err := maya.CacheDecode(&asset, &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: asset.GetLicense,
   })
}

func (c *client) do_mfa() error {
   var signin molotov.SigninResponse
   err := maya.CacheDecode(&signin)
   if err != nil {
      return err
   }
   signin2, err := signin.VerifyMFA(string(c.code))
   if err != nil {
      return err
   }
   return maya.CacheEncode(signin2)
}

func (c *client) do_username_password() error {
   signin, err := molotov.Signin(string(c.username), string(c.password))
   if err != nil {
      return err
   }
   if err := maya.CacheEncode(signin); err != nil {
      return err
   }
   if signin.Token != "" {
      log.Printf("MFA required (%s): run with -code <emailed code>", signin.Type)
   }
   return nil
}
