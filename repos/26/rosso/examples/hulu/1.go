package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hulu"
   "log"
   "os"
)

func (c *config) do_address() error {
   var device hulu.Device
   err := maya.CacheDecode(&device)
   if err != nil {
      return err
   }
   err = device.TokenRefresh()
   if err != nil {
      return err
   }
   deep_link, err := device.DeepLink(
      hulu.ParseId(string(c.address)),
   )
   if err != nil {
      return err
   }
   playlist, err := device.Playlist(deep_link.EabId)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playlist.StreamUrl}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, playlist)
}

func (c *config) do_dash_id() error {
   var (
      manifest maya.Manifest
      playlist hulu.Playlist
   )
   err := maya.CacheDecode(c, &manifest, &playlist)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: playlist.FetchPlayReady,
   })
}

func (c *config) do_email_password() error {
   device, err := hulu.FetchDevice(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(device)
}
