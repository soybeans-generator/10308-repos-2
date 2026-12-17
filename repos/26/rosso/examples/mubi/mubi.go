package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/mubi"
   "fmt"
   "log"
   "os"
   "path"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(client).do()
   if err != nil {
      log.Fatal(err)
   }
}

type client struct {
   Widevine  maya.FlagString
   address   maya.FlagString
   cache     maya.Cache
   dash_id   maya.FlagString
   link_code maya.FlagBool
   mubi_id   maya.FlagInt
   season    maya.FlagInt
   session   maya.FlagBool
}

func (*client) Cache() string {
   return "/rosso/examples/mubi/client"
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
      {Name: "link-code", Value: &c.link_code},
      {Name: "session", Value: &c.session},
      {Name: "address", Value: &c.address, Usage: "film or series URL"},
      {Name: "season", Value: &c.season, Needs: []string{"address"}},
      {Name: "mubi-id", Value: &c.mubi_id},
      {Name: "dash-id", Value: &c.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if flags.IsSet(&c.Widevine) {
      return maya.CacheEncode(c)
   }
   if c.link_code {
      return c.do_link_code()
   }
   if c.session {
      return c.do_session()
   }
   if c.address != "" {
      if c.season >= 1 {
         return c.do_address_season()
      }
      return c.do_address()
   }
   if c.mubi_id >= 1 {
      return c.do_mubi()
   }
   if c.dash_id != "" {
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "mubi")
}

func (c *client) do_address() error {
   slug := path.Base(string(c.address))
   film, err := mubi.FetchFilm(slug)
   if err != nil {
      return err
   }
   fmt.Println(film)
   return nil
}

func (c *client) do_address_season() error {
   slug := path.Base(string(c.address))
   episodes, err := mubi.FetchEpisodes(slug, int(c.season))
   if err != nil {
      return err
   }
   for i, episode := range episodes {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(episode)
   }
   return nil
}

func (c *client) do_dash_id() error {
   var (
      manifest maya.Manifest
      session  mubi.Session
   )
   err := maya.CacheDecode(&manifest, &session)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(c.dash_id), &maya.Options{
      Device:  string(c.Widevine),
      Drm:     maya.DrmWidevine,
      License: session.FetchWidevine,
   })
}

func (c *client) do_link_code() error {
   link_code, err := mubi.FetchLinkCode()
   if err != nil {
      return err
   }
   fmt.Println(link_code)
   return maya.CacheEncode(link_code)
}

func (c *client) do_mubi() error {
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

func (c *client) do_session() error {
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
