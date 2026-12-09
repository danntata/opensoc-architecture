# OpenSOC Zeek sensor policy: JSON logs, ISO8601 timestamps, standard protocol analysers.
@load base/protocols/conn
@load base/protocols/dns
@load base/protocols/http
@load base/protocols/ssl
@load policy/protocols/conn/known-hosts

redef LogAscii::use_json = T;
redef LogAscii::json_timestamps = JSON::TS_ISO8601;
