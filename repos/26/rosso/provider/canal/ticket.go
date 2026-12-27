package canal

import (
   "bytes"
   "encoding/json/v2"
   "errors"
   "fmt"
   "net/http"
   "strings"
)

type Ticket struct {
   Ticket      string   `json:"ticket"`
   Label       string   `json:"label"`
   LabelParams []string `json:"labelParams"`
   UserCode    string   `json:"userCode"`
   ErrorLevel  string   `json:"errorLevel"`
   Message     string   `json:"Message"`
}

func FetchTicket() (*Ticket, error) {
   body, err := marshal(map[string]any{
      "deviceInfo": map[string]string{
         "brand":        "m7cp", // sg.ui.sso.fatal.internal_error
         "deviceModel":  "Firefox",
         "deviceOem":    "Firefox",
         "deviceSerial": device_serial,
         "deviceType":   "PC",
         "osVersion":    "Windows 10",
      },
   })
   if err != nil {
      return nil, err
   }
   client, err := get_client(login_url, body)
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest("POST", login_url, bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   req.Header.Set("authorization", client)
   req.Header.Set("user-agent", user_agent)
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result Ticket
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   if result.Label != "" {
      return nil, &result
   }
   return &result, nil
}

func (t *Ticket) Error() string {
   data := &strings.Builder{}
   fmt.Fprintln(data, "label:", t.Label)
   fmt.Fprintln(data, "labelParams:", strings.Join(t.LabelParams, ","))
   fmt.Fprintln(data, "userCode:", t.UserCode)
   fmt.Fprintln(data, "errorLevel:", t.ErrorLevel)
   fmt.Fprintln(data, "message:", t.Message)
   return data.String()
}

func (t *Ticket) Login(username, password string) (*Login, error) {
   body, err := marshal(map[string]any{
      "ticket": t.Ticket,
      "userInput": map[string]string{
         "username": username,
         "password": password,
      },
   })
   if err != nil {
      return nil, err
   }
   client, err := get_client(login_url, body)
   if err != nil {
      return nil, err
   }
   req, err := http.NewRequest("POST", login_url, bytes.NewReader(body))
   if err != nil {
      return nil, err
   }
   req.Header.Set("authorization", client)
   req.Header.Set("user-agent", user_agent)
   resp, err := Do(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result Login
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   if resp.StatusCode != http.StatusOK {
      return nil, errors.New(resp.Status)
   }
   return &result, nil
}
