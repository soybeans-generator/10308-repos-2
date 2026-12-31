package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hboMax"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Do: "initiate"},
   {Do: "login"},
   {Do: "movie"},
   {Do: "edit"},
   {Do: "dash"},
   {Initiate: "amer"},
   {Initiate: "apac"},
   {Initiate: "emea"},
   {Initiate: "latam"},
   {PlayReady: "SL3000 SQY SMART+TV"},
   {Movie: "bebe611d-8178-481a-a4f2-de743b5b135a"},
   {Edit: "e11906cd-ace6-4365-aeb5-88396d53610b"},
   {Dash: "v18"},
}

func do_login() error {
   var st hboMax.Cookie
   err := maya.CacheRead(&st)
   if err != nil {
      return err
   }
   login, err := st.LoginRequest()
   if err != nil {
      return err
   }
   return maya.CacheWrite(login)
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Dash      string
   Do        string
   Edit      string
   Initiate  string
   Movie     string
   PlayReady string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("hboMax write")
      log.Print("hboMax read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("hboMax.txt", configs)
   }
   err := maya.ConfigRead("hboMax.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "initiate":
      return c.do_initiate()
   case "login":
      return do_login()
   case "movie":
      return c.do_movie()
   case "edit":
      return c.do_edit()
   case "dash":
      return c.do_dash()
   }
   return nil
}
func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var playback hboMax.Playback
   err = maya.CacheRead(&playback)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmPlayReady,
      License: playback.PlayReadyRequest,
      Device:  c.PlayReady,
   })
}

func (c *config) do_edit() error {
   var login hboMax.Login
   err := maya.CacheRead(&login)
   if err != nil {
      return err
   }
   playback, err := hboMax.PlayReadyRequest(login.Token, c.Edit)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: playback.GetManifest()}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(playback)
}
func (c *config) do_initiate() error {
   st, err := hboMax.StRequest()
   if err != nil {
      return err
   }
   initiate, err := hboMax.InitiateRequest(st, c.Initiate)
   if err != nil {
      return err
   }
   fmt.Println(initiate)
   return maya.CacheWrite(st)
}

func (c *config) do_movie() error {
   var login hboMax.Login
   err := maya.CacheRead(&login)
   if err != nil {
      return err
   }
   results, err := hboMax.MovieRequest(login.Token, c.Movie)
   if err != nil {
      return err
   }
   for i, result := range hboMax.MovieResults(results) {
      if i >= 1 {
         fmt.Println()
      }
      fmt.Println(result)
   }
   return nil
}
