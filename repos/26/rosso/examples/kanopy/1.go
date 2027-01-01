package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/kanopy"
   "log"
   "net/http"
   "os"
)

func (c *config) do_dash_id() error {
   login := &kanopy.Login{}
   membership := &kanopy.Membership{}
   video := &kanopy.Video{}
   err := maya.CacheRead(c, login, membership, video)
   if err != nil {
      return err
   }
   play, err := kanopy.CreatePlay(login, membership, video) // PLAY IS POISONED
   if err != nil {
      return err
   }
   manifest, err := play.GetDash() // MANIFEST IS POISONED
   if err != nil {
      return err
   }
   maya_manifest := maya.Manifest{Url: manifest.Url}
   if err = maya_manifest.Fetch(); err != nil {
      return err
   }
   http.DefaultTransport = &kanopy.Transport{Base: http.DefaultTransport}
   return maya_manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device: string(c.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         return kanopy.CreateLicense(login, manifest, body)
      },
   })
}
