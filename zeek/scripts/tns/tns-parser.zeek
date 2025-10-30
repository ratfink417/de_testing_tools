# tns-parser.zeek -- Zeek 7.0.10 compatible
# Version: 1.0.4-final
# Purpose: Parse Oracle TNS traffic to extract USER logins, SQL statements, and errors
# Author: Community Contribution
# License: MIT

module TNS;

#############################
# Global State Definitions  #
#############################

# Track latest seen USER per connection
global user_table: table[string] of string &default = "";

# Track latest seen SQL per connection
global sql_table: table[string] of string &default = "";

# Critical Oracle/TNS errors that will trigger a Notice
global critical_errors: set[pattern] = {
    /ORA-00600/,/ORA-07445/,/ORA-01555/,/ORA-01017/,/ORA-01652/,
    /ORA-01653/,/ORA-01654/,/ORA-03113/,/ORA-03114/,/ORA-03135/,
    /ORA-04031/,/ORA-08103/,/ORA-08102/,/ORA-19809/,/ORA-19815/,
    /ORA-19502/,/ORA-19504/,/ORA-19505/,/ORA-00376/,/ORA-01157/,
    /ORA-01017/,/ORA-28000/,/ORA-28001/,/ORA-28002/,/ORA-28009/,
    /ORA-01031/,/ORA-00942/,/ORA-01722/,/ORA-28040/,/ORA-28043/,
    /TNS-12541/,/TNS-12514/,/TNS-12516/,/TNS-12543/,
    /TNS-12560/,/TNS-12154/,/TNS-12537/,/TNS-12547/,
    /TNS-12508/,/TNS-12518/,/TNS-12525/
};

# SQL keywords to search for (lowercase, case-insensitive matching applied)
global sql_keywords = {
    "select", "insert", "delete", "update", "merge",
    "create", "alter", "drop", "truncate",
    "commit", "rollback", "savepoint",
    "grant", "revoke", "alter session", "alter system", "execute"
};

# Deduplication maps (avoid duplicate log entries per connection)
global seen_errors: table[string] of table[string] of bool &default = table();
global seen_sqls: table[string] of table[string] of bool &default = table();

#############################
# Log Record Definitions    #
#############################

export {
    # Base connection log
    type Info: record {
        ts: string &log;
        uid: string &log;
        orig_h: addr &log;
        orig_p: port &log;
        resp_h: addr &log;
        resp_p: port &log;
        user: string &log;
    };

    # SQL activity log
    type sql_Info: record {
        ts: string &log;
        uid: string &log;
        orig_h: addr &log;
        orig_p: port &log;
        resp_h: addr &log;
        resp_p: port &log;
        user: string &log;
        sqltext: string &log;
    };

    # Oracle/TNS error log
    type err_Info: record {
        ts: string &log;
        uid: string &log;
        orig_h: addr &log;
        orig_p: port &log;
        resp_h: addr &log;
        resp_p: port &log;
        user: string &log;
        error: string &log;
    };

    # Register log streams
    redef enum Log::ID += { TNS_LOG, TNS_ERROR_LOG, TNS_SQL_LOG };
}

# Custom notice type for critical TNS/Oracle errors
redef enum Notice::Type += {
    TNS::ORA_Error
};

#############################
# Utility Functions         #
#############################

# Replace non-printable characters with spaces
function clean_sql(s: string): string
{
    local result = "";
    local i: count = 1;
    while ( i <= |s| )
    {
        local ch = sub_bytes(s, i, 1);
        local n = bytestring_to_count(ch, F); # F = big-endian
        if ( n >= 32 && n <= 126 )
            result += ch;
        else
            result += " ";
        i += 1;
    }
    return result;
}

# Remove NULL bytes and normalize whitespace
function remove_null_bytes(s: string): string
{
    local result = s;
    while ( /\x00/ in result )
        result = sub(result, /\x00/, "");
    result = sub(result, /[\r\n\t ]+/, " ");
    return result;
}

# Build a unique key for connection tracking
function conn_key(c: connection): string
{
    return fmt("%s:%d-%s:%d", c$id$orig_h, c$id$orig_p, c$id$resp_h, c$id$resp_p);
}

# Case-safe lowercase conversion
function to_lowercase(s: string): string
{
    return to_lower(s);
}

#############################
# Zeek Events               #
#############################

event zeek_init()
{
    # Enable payload capture for Oracle TNS (TCP/1521)
    tcp_content_delivery_ports_orig[1521/tcp] = T;
    tcp_content_delivery_ports_resp[1521/tcp] = T;

    # Initialize custom log streams
    Log::create_stream(TNS_LOG, [$columns=TNS::Info, $path="tns"]);
    Log::create_stream(TNS_ERROR_LOG, [$columns=TNS::err_Info, $path="tns-error"]);
    Log::create_stream(TNS_SQL_LOG, [$columns=TNS::sql_Info, $path="tns-sql"]);
}

# Process TCP payloads for TNS parsing
event tcp_contents(c: connection, is_orig: bool, seq: count, contents: string)
{
    if ( |contents| == 0 )
        return;

    local key = conn_key(c);
    local user: string = "";
    local sql: string = "";
    local error: string = "";
    local time_readable = strftime("%Y-%m-%d %H:%M:%S", network_time());

    # --- USER extraction ---
    local tokens_user = split_string(contents, /[()\t\r\n]+/);
    for ( idx in tokens_user )
    {
        local tok = tokens_user[idx];
        if ( /^USER=/ in tok )
        {
            user = sub(tok, /^USER=/, "");
            if ( user != "" )
                user_table[key] = user;
        }
    }
    if ( user == "" && key in user_table )
        user = user_table[key];

    # --- SQL extraction (case-insensitive) ---
    local contents_lc: string = to_lowercase(contents);
    for ( kw in sql_keywords )
    {
        local pos: count = strstr(contents_lc, kw);
        if ( pos > 0 )
        {
            local sql_raw: string = sub_bytes(contents, pos, 1000);
            local sql_clean: string = clean_sql(sql_raw);

            if ( !(key in seen_sqls) )
                seen_sqls[key] = table();

            local date_str_1 = strftime("%Y-%m-%d", network_time());
            local sql_key = fmt("%s|%s", date_str_1, sql_clean);

            if ( !(sql_key in seen_sqls[key]) )
            {
                local e2: sql_Info = [$ts=time_readable,
                                      $uid=c$uid,
                                      $orig_h=c$id$orig_h,
                                      $orig_p=c$id$orig_p,
                                      $resp_h=c$id$resp_h,
                                      $resp_p=c$id$resp_p,
                                      $user=user,
                                      $sqltext=sql_clean];
                Log::write(TNS_SQL_LOG, e2);
                seen_sqls[key][sql_key] = T;
            }
            sql_table[key] = sql_clean;
        }
    }

    # --- ERROR extraction ---
    local err_start = strstr(contents, "ORA-");
    if ( err_start == 0 )
        err_start = strstr(contents, "TNS-");
    if ( err_start > 0 )
    {
        local err_raw = sub_bytes(contents, err_start, 500);
        error = clean_sql(remove_null_bytes(err_raw));
    }
    if ( error != "" )
    {
        if ( !(key in seen_errors) )
            seen_errors[key] = table();
        local error_key = fmt("%s|%s", time_readable, error);
        if ( error_key !in seen_errors[key] )
        {
            local e1: err_Info = [$ts=time_readable,
                                  $uid=c$uid,
                                  $orig_h=c$id$orig_h,
                                  $orig_p=c$id$orig_p,
                                  $resp_h=c$id$resp_h,
                                  $resp_p=c$id$resp_p,
                                  $user=user,
                                  $error=error];
            Log::write(TNS_ERROR_LOG, e1);
            seen_errors[key][error_key] = T;
        }
    }

    # --- Notice for critical errors ---
    for ( err in critical_errors )
    {
        if ( err in contents )
        {
            NOTICE([
                $note=TNS::ORA_Error,
                $msg=fmt("Critical TNS error detected: %s | SRC %s:%d -> DST %s:%d | USER=%s",
                         contents, c$id$orig_h, c$id$orig_p, c$id$resp_h, c$id$resp_p, user),
                $conn=c
            ]);
            break;
        }
    }
}

# Cleanup when connection is removed
event connection_state_remove(c: connection)
{
    local key = conn_key(c);
    if ( key in user_table )
    {
        local r: Info = [$ts=strftime("%Y-%m-%d %H:%M:%S", network_time()),
                         $uid=c$uid,
                         $orig_h=c$id$orig_h,
                         $orig_p=c$id$orig_p,
                         $resp_h=c$id$resp_h,
                         $resp_p=c$id$resp_p,
                         $user=user_table[key]];
        Log::write(TNS_LOG, r);
        delete user_table[key];
    }
    if ( key in sql_table )
        delete sql_table[key];
    if ( key in seen_errors )
        delete seen_errors[key];
    if ( key in seen_sqls )
        delete seen_sqls[key];
}
