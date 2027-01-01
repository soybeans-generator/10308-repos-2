package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/oldflix"
   "log"
   "os"
)

func (c *config) do_browse() error {
   var login oldflix.Login
   err := maya.CacheDecode(&login)
   if err != nil {
      return err
   }
   browse, err := login.FetchBrowse(string(c.browse))
   if err != nil {
      return err
   }
   original, err := browse.GetOriginal()
   if err != nil {
      return err
   }
   watch, err := browse.FetchWatch(original.Id, login.Token)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: watch.Playlist[0].File}
   if err = manifest.HlsList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (c *config) do_hls_id() error {
   var manifest maya.Manifest
   err := maya.CacheDecode(&manifest)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(int(c.hls_id), nil)
}

func (c *config) do_username_password() error {
   login, err := oldflix.FetchLogin(string(c.username), string(c.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(login)
}
