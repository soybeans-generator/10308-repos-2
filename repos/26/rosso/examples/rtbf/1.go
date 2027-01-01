package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/rtbf"
   "log"
   "os"
)

func (c *config) do_address() error {
   var account rtbf.Account
   err := maya.CacheDecode(&account)
   if err != nil {
      return err
   }
   path, err := rtbf.GetPath(string(c.address))
   if err != nil {
      return err
   }
   asset_id, err := rtbf.FetchAssetId(path)
   if err != nil {
      return err
   }
   identity, err := account.Identity()
   if err != nil {
      return err
   }
   session, err := identity.Session()
   if err != nil {
      return err
   }
   entitlement, err := session.Entitlement(asset_id)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = entitlement.GetDash()
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheWrite(entitlement, &manifest)
}

func (c *config) do_dash() error {
   var (
      entitlement rtbf.Entitlement
      manifest    maya.Manifest
   )
   err := maya.CacheDecode(&entitlement, &manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: entitlement.FetchWidevine,
   })
}
