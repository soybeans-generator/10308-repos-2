package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/molotov"
   "log"
   "os"
)

func (c *config) do_asset_id() error {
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

func (c *config) do_code() error {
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

func (c *config) do_dash_id() error {
   var (
      asset    molotov.AssetResponse
      manifest maya.Manifest
   )
   err := maya.CacheDecode(&asset, c, &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: asset.GetLicense,
   })
}

func (c *config) do_username_password() error {
   signin, err := molotov.Signin(string(c.username), string(c.password))
   if err != nil {
      return err
   }
   if err := maya.CacheEncode(signin); err != nil {
      return err
   }
   if signin.Token != "" {
      log.Printf("MFA required (%v): run with -code <emailed code>", signin.Type)
   }
   return nil
}
