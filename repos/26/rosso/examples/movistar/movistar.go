package main

import (
   "errors"
   "log"
   "os"

   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/movistar"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(client).do(); err != nil {
      log.Fatal(err)
   }
}

type client struct {
   Widevine maya.FlagString
   cache    maya.Cache
   content  maya.FlagString
   dashID   maya.FlagString
   email    maya.FlagString
   password maya.FlagString
}

func (*client) CachePath() string { return "rosso/examples/movistar/client" }

func (c *client) do() error {
   if err := c.cache.Setup(); err != nil {
      return err
   }
   if err := c.cache.Decode(c); err != nil && !os.IsNotExist(err) {
      return err
   }
   flags := maya.FlagSet{
      {Name: "widevine-folder", Value: &c.Widevine},
      {Name: "email", Value: &c.email, Needs: []string{"password"}},
      {Name: "password", Value: &c.password, Needs: []string{"email"}},
      {Name: "content", Value: &c.content},
      {Name: "dash-id", Value: &c.dashID},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case flags.IsSet(&c.Widevine):
      return c.cache.Encode(c)
   case c.email != "":
      return c.do_email_password()
   case c.content != "":
      return c.do_content()
   case c.dashID != "":
      return c.do_dash_id()
   }
   return flags.Usage(os.Stderr, "movistar")
}

func (c *client) do_content() error {
   var a movistar.Account
   if err := c.cache.Decode(&a); err != nil {
      return err
   }
   conf, err := movistar.LoadConf(string(c.cache))
   if err != nil {
      return err
   }
   s, err := conf.Restore(a)
   if err != nil {
      return err
   }
   if err := s.Ficha(string(c.content)); err != nil {
      return err
   }
   if err := s.CdnToken(); err != nil {
      return err
   }
   manifest, err := maya.DashList(s.Manifest, map[string]string{"x-tcdn-token": s.Tcdn})
   if err != nil {
      return err
   }
   t := s.Track()
   return c.cache.Encode(manifest, &t)
}

func (c *client) do_dash_id() error {
   var (
      a        movistar.Account
      manifest maya.Manifest
      t        movistar.Track
   )
   if err := c.cache.Decode(&a); err != nil {
      return err
   }
   if err := c.cache.Decode(&manifest, &t); err != nil {
      return err
   }
   conf, err := movistar.LoadConf(string(c.cache))
   if err != nil {
      return err
   }
   s, err := conf.Restore(a)
   if err != nil {
      return err
   }
   if s.Token == "" {
      return errors.New("no token, run again with --email and --password")
   }
   s.Restore(t)
   log.Printf("x-tcdn-token: %s", t.Tcdn)
   return manifest.DashDownload(string(c.dashID), &maya.Options{
      Device: string(c.Widevine),
      Drm:    maya.DrmWidevine,
      License: func(body []byte) ([]byte, error) {
         if err := s.ContentToken(); err != nil {
            return nil, err
         }
         return s.License(body)
      },
   })
}

func (c *client) do_email_password() error {
   conf, err := movistar.LoadConf(string(c.cache))
   if err != nil {
      return err
   }
   s, err := conf.Session()
   if err != nil {
      return err
   }
   token, err := s.Grant(string(c.email), string(c.password))
   if err != nil {
      return err
   }
   a, err := s.AccountInfo(token)
   if err != nil {
      return err
   }
   if a.DeviceID, err = s.RegisterDevice(token, a.AccountNumber); err != nil {
      return err
   }
   account, err := s.InitData(token, a.AccountNumber, a.DeviceID)
   if err != nil {
      return err
   }
   return c.cache.Encode(account)
}
