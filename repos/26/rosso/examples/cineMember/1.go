package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/cineMember"
   "log"
   "os"
)

func (c *config) do_address() error {
   phpSessId := &cineMember.Cookie{}
   err := maya.CacheDecode(phpSessId)
   if err != nil {
      return err
   }
   id, err := cineMember.FetchId(string(c.address))
   if err != nil {
      return err
   }
   stream, err := cineMember.FetchStream(phpSessId, id)
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = stream.GetDash()
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (c *config) do_dash_id() error {
   var manifest maya.Manifest
   err := maya.CacheDecode(&manifest)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), nil)
}
