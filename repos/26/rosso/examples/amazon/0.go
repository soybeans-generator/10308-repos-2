package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amazon"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {BitrateAdaptation: "CBR"},
   {BitrateAdaptation: "CVBR"},
   {Do: "complete login"},
   {Do: "initiate login"},
   {Do: "playback"},
   {Do: "title"},
   {DynamicRange: "DolbyVision"},
   {DynamicRange: "HDR10"},
   {DynamicRange: "None"},
   {VideoCodec: "H264"},
   {VideoCodec: "H265"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   BitrateAdaptation string
   DeviceTypeId      string
   Do                string
   DynamicRange      string
   VideoCodec        string
   PlayReady         string
   Dash              string
   Title             string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("amazon write")
      log.Print("amazon read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("amazon.txt", configs)
   }
   err := maya.ConfigRead("amazon.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "initiate login":
      return c.do_initiate_login()
   case "complete login":
      return c.do_complete_login()
   case "title":
      return c.do_title()
   case "playback":
      return c.do_playback()
   case "dash":
      return c.do_dash()
   }
   return nil
}
