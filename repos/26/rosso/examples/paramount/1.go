package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/paramount"
   "log"
   "os"
)

func (c *config) do_content_id() error {
   err := maya.CacheDecode(c)
   if err != nil {
      return err
   }
   app, err := paramount.GetApp(string(c.App))
   if err != nil {
      return err
   }
   var cbs_com *paramount.Cookie
   if c.cookie {
      cbs_com = &paramount.Cookie{}
      err = maya.CacheDecode(cbs_com)
      if err != nil {
         return err
      }
   }
   session, err := app.FetchStreamingUrl(string(c.ContentId), cbs_com)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: session.StreamingUrl}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}

func (c *config) do_dash_id() error {
   // 1. manifest
   var manifest maya.Manifest
   err := maya.CacheDecode(&manifest)
   if err != nil {
      return err
   }
   // 2. app
   app, err := paramount.GetApp(string(c.App))
   if err != nil {
      return err
   }
   // 3. cookie
   var cbs_com *paramount.Cookie
   if c.cookie {
      cbs_com = &paramount.Cookie{}
      err = maya.CacheDecode(cbs_com)
      if err != nil {
         return err
      }
   }
   // 4. session
   session, err := app.FetchPlayReady(string(c.ContentId), cbs_com)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: session.Fetch,
   })
}
