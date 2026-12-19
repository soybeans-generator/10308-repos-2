package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/molotov"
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
   asset_id maya.FlagString
   code     maya.FlagString
   dash_id  maya.FlagString
   username maya.FlagString
   password maya.FlagString
}

func (*settings) Cache() string {
   return "rosso/examples/molotov/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "widevine-folder", Value: &s.Widevine},
      {Name: "username", Value: &s.username, Needs: []string{"password"}},
      {Name: "password", Value: &s.password, Needs: []string{"username"}},
      {Name: "code", Value: &s.code},
      {Name: "asset-id", Value: &s.asset_id},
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
   if s.username != "" {
      if s.password != "" {
         return s.do_username_password()
      }
   }
   if s.code != "" {
      return s.do_mfa()
   }
   if s.asset_id != "" {
      return s.do_asset_id()
   }
   if s.dash_id != "" {
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "molotov")
}

func (s *settings) do_asset_id() error {
   var signin molotov.SigninResponse
   err := maya.CacheDecode(&signin)
   if err != nil {
      return err
   }
   asset, err := signin.GetAsset(string(s.asset_id))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: asset.Stream.URL}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(asset, &manifest)
}

func (s *settings) do_dash_id() error {
   var (
      asset    molotov.AssetResponse
      manifest maya.Manifest
   )
   err := maya.CacheDecode(&asset, &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.Widevine),
      Drm:     maya.DrmWidevine,
      License: asset.GetLicense,
   })
}

func (s *settings) do_mfa() error {
   var signin molotov.SigninResponse
   err := maya.CacheDecode(&signin)
   if err != nil {
      return err
   }
   signin2, err := signin.VerifyMFA(string(s.code))
   if err != nil {
      return err
   }
   return maya.CacheEncode(signin2)
}

func (s *settings) do_username_password() error {
   signin, err := molotov.Signin(string(s.username), string(s.password))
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
