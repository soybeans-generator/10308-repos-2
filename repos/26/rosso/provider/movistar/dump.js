// dump.js
var pkg = "es.plus.yomvi";
var names = ["getkeyPhoneHours", "getkeyPhoneMinutes", "getkeyPhoneSeconds",
             "getvaluePhoneHours", "getvaluePhoneMinutes", "getvaluePhoneSeconds"];

function attempt(n) {
  Java.perform(function () {
    var MDC;
    try {
      MDC = Java.use("es.plus.yomvi.MockDateConverter");
    } catch (e) {
      if (n <= 0) { console.log("class never loaded: " + e); return; }
      setTimeout(function () { attempt(n - 1); }, 1000);
      return;
    }
    var m = MDC.$new();
    var p = {};
    names.forEach(function (k) { p[k] = m[k](pkg).toString(); });
    names.forEach(function (k) { console.log(k + " = " + p[k]); });
    console.log("KEY    = " + p.getkeyPhoneHours + p.getkeyPhoneMinutes + p.getkeyPhoneSeconds);
    console.log("SECRET = " + p.getvaluePhoneHours + p.getvaluePhoneMinutes + p.getvaluePhoneSeconds);
  });
}

attempt(30);
