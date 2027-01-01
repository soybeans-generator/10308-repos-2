package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/mubi"
   "fmt"
   "log"
   "os"
   "path"
)

func do_link_code() error {
   link_code, err := mubi.FetchLinkCode()
   if err != nil {
      return err
   }
   fmt.Println(link_code)
   return maya.CacheEncode(link_code)
}

func do_session() error {
   var link_code mubi.LinkCode
   err := maya.CacheDecode(&link_code)
   if err != nil {
      return err
   }
   session, err := link_code.FetchSession()
   if err != nil {
      return err
   }
   return maya.CacheEncode(session)
}

func (c *config) do_address() error {
   slug := path.Base(string(c.address))
   film, err := mubi.FetchFilm(slug)
   if err != nil {
      return err
   }
   fmt.Println(film)
   return nil
}

func (c *config) do_dash_id() error {
   var (
      manifest maya.Manifest
      session  mubi.Session
   )
   err := maya.CacheDecode(c, &manifest, &session)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: session.FetchWidevine,
   })
}

func (c *config) do_mubi() error {
   var session mubi.Session
   err := maya.CacheDecode(&session)
   if err != nil {
      return err
   }
   err = session.FetchViewing(int(c.mubi_id))
   if err != nil {
      return err
   }
   secure_url, err := session.FetchSecureUrl(int(c.mubi_id))
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: secure_url.GetManifest()}
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}
