use axum::http::StatusCode;
use serde_json::{Value, json};
use umber::Umber;
use umber::sqlx::{AssertSqlSafe, Connection, Executor, PgConnection};
use umber_testing::{Answer, App, config, sign, until};

use crate::storage::{StorageCalls, refusal, refused};

struct Kept {
    app: App,
    service: String,
}

/// `kept`, which keeps versions.
async fn kept() -> Kept {
    let kept = Kept { app: App::start().await, service: sign(json!({ "role": "service_role" })) };
    kept.keep("ENABLED").await;
    kept
}

fn said(answer: &Answer) -> Value {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.json());
    answer.json()
}

impl Kept {
    async fn ask(&self, method: &str, path: &str, body: Value) -> Answer {
        self.app.storage(method, path, &self.service, body).await
    }

    async fn keep(&self, status: &str) {
        said(&self.ask("PUT", "/bucket/kept", json!({ "versioning_status": status })).await);
    }

    async fn write(&self, name: &str, text: &str) {
        let call = self.app.call("POST", &format!("/storage/v1/object/{name}"));
        let call = call.token(&self.service).header("x-upsert", "true").body(text.to_owned());
        said(&call.send().await);
    }

    async fn read(&self, name: &str) -> String {
        let answer = self.ask("GET", &format!("/object/{name}"), json!({})).await;
        match answer.status {
            StatusCode::OK => String::from_utf8(answer.bytes).unwrap(),
            _ => refusal(&answer).1,
        }
    }

    /// The versions of an object, latest first, and what they are.
    async fn versions(&self, name: &str) -> Vec<(String, &'static str)> {
        let body = json!({
            "prefix": name, "exactMatch": true, "noncurrentVersions": "include", "deleteMarkers": "include",
        });
        let rows = said(&self.ask("POST", "/object/list/kept", body).await);
        let rows = rows.as_array().unwrap().iter().map(|row| {
            let is = match (row["archived_at"].is_null(), row["is_delete_marker"] == true) {
                (true, false) => "current",
                (true, true) => "removed",
                (false, false) => "old",
                (false, true) => "old removed",
            };
            (row["version"].as_str().unwrap().to_owned(), is)
        });
        rows.collect()
    }

    async fn are(&self, name: &str) -> Vec<&'static str> {
        self.versions(name).await.into_iter().map(|(_, is)| is).collect()
    }
}

fn moving(from: &str, to: &str, more: Value) -> Value {
    let mut body = json!({ "bucketId": "kept", "sourceKey": from, "destinationKey": to });
    body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    body
}

#[tokio::test]
async fn keeps_a_file_for_every_version() {
    let kept = kept().await;
    for text in ["one", "two", "three"] {
        kept.write("kept/a", text).await;
    }
    assert_eq!(kept.app.files(), 3);
    let versions = kept.versions("a").await;
    assert_eq!(kept.are("a").await, ["current", "old", "old"]);
    for ((version, _), text) in versions.iter().zip(["three", "two", "one"]) {
        assert_eq!(kept.read(&format!("kept/a?versionId={version}")).await, text);
        assert_eq!(kept.read(&format!("authenticated/kept/a?versionId={version}")).await, text);
        let info = format!("/object/info/kept/a?versionId={version}");
        assert_eq!(said(&kept.ask("GET", &info, json!({})).await)["version"], json!(version));
    }
    // A name not there gets a marker as well, but not one no object could have.
    let gone = json!({ "prefixes": ["a", "a", "never", "../a"] });
    let gone = said(&kept.ask("DELETE", "/object/kept", gone).await);
    assert_eq!(gone.as_array().unwrap().len(), 2);
    assert_eq!((kept.read("kept/a").await, kept.app.files()), ("NoSuchKey".into(), 3));
    assert_eq!(kept.are("never").await, ["removed"]);

    // With the marker goes that it is removed.
    let marker = &kept.versions("a").await[0].0;
    said(&kept.ask("DELETE", &format!("/object/kept/a?versionId={marker}"), json!({})).await);
    assert_eq!(kept.read("kept/a").await, "three");
    let all: Vec<_> =
        versions.iter().map(|(version, _)| json!({ "path": "a", "versionId": version })).collect();
    let gone = kept.ask("DELETE", "/object/kept", json!({ "prefixes": all[1..] })).await;
    assert_eq!(said(&gone).as_array().unwrap().len(), 2);
    assert_eq!((kept.read("kept/a").await, kept.app.files()), ("three".into(), 1));
    let path = format!("/object/kept/a?versionId={}", versions[1].0);
    assert_eq!(refusal(&kept.ask("DELETE", &path, json!({})).await), refused("404", "NoSuchKey"));

    kept.write("kept/a", "four").await;
    said(&kept.ask("POST", "/bucket/kept/empty", json!({})).await);
    assert_eq!((kept.are("a").await.len(), kept.app.files()), (0, 0));
}

#[tokio::test]
async fn writes_over_the_same_version_while_suspended() {
    let kept = kept().await;
    kept.write("kept/a", "one").await;
    kept.keep("SUSPENDED").await;
    for text in ["two", "three"] {
        kept.write("kept/a", text).await;
        assert_eq!((kept.are("a").await, kept.app.files()), (vec!["current", "old"], 2));
    }
    // Twice, as the second finds a marker in its place.
    for _ in 0..2 {
        said(&kept.ask("DELETE", "/object/kept/a", json!({})).await);
        assert_eq!((kept.are("a").await, kept.app.files()), (vec!["removed", "old"], 1));
    }
    let back = kept.app.call("POST", "/storage/v1/object/kept/a").token(&kept.service).body("four");
    said(&back.send().await);
    assert_eq!((kept.read("kept/a").await, kept.app.files()), ("four".into(), 2));
    // What was written without versions becomes one.
    kept.keep("ENABLED").await;
    kept.write("kept/a", "five").await;
    assert_eq!((kept.are("a").await, kept.app.files()), (vec!["current", "old", "old"], 3));
}

#[tokio::test]
async fn moves_versions_between_buckets() {
    let kept = kept().await;
    for text in ["one", "two"] {
        kept.write("kept/a", text).await;
    }
    kept.write("open/b", "there").await;
    let go = async |body| {
        let answer = kept.ask("POST", "/object/move", body).await;
        match answer.status {
            StatusCode::OK => "moved".to_owned(),
            _ => refusal(&answer).1,
        }
    };
    let open = json!({ "destinationBucket": "open" });
    assert_eq!(go(moving("a", "a", json!({}))).await, "moved");
    assert_eq!(kept.are("a").await, ["current", "old"]);
    assert_eq!(go(moving("a", "b", open.clone())).await, "KeyAlreadyExists");
    assert_eq!(go(moving("a", "a", open)).await, "moved");
    assert_eq!((kept.are("a").await, kept.app.files()), (vec!["removed", "old", "old"], 4));
    assert_eq!(kept.read("open/a").await, "two");

    // A version that is named goes, wherever to.
    let first = kept.versions("a").await[2].0.clone();
    let named = json!({ "sourceVersionId": first });
    assert_eq!(go(moving("a", "a", named.clone())).await, "moved");
    assert_eq!(kept.are("a").await, ["current", "old removed", "old"]);
    assert_eq!((kept.read("kept/a").await, kept.app.files()), ("one".into(), 4));
    assert_eq!(go(moving("a", "a", named)).await, "NoSuchKey");

    // Where there are none there is nothing to do, but the one that is there can be named.
    let own = json!({ "bucketId": "open", "sourceKey": "a", "destinationKey": "a" });
    let mut own = moving("a", "a", own);
    let info = said(&kept.ask("GET", "/object/info/open/a", json!({})).await);
    own["sourceVersionId"] = info["version"].clone();
    assert_eq!(go(own).await, "moved");
    assert_eq!((kept.read("open/a").await, kept.app.files()), ("two".into(), 4));
    let path = |version: &str| format!("/object/open/a?versionId={version}");
    let none = kept.ask("DELETE", &path("x"), json!({})).await;
    assert_eq!(refusal(&none), refused("404", "NoSuchKey"));
    let version = info["version"].as_str().unwrap();
    said(&kept.ask("DELETE", &path(version), json!({})).await);
    assert_eq!((kept.read("open/a").await, kept.app.files()), ("NoSuchKey".into(), 3));
}

#[tokio::test]
async fn asks_policies_about_each_version() {
    let kept = kept().await;
    let (ada, token) = kept.app.user().await;
    let (_, stranger) = kept.app.user().await;
    let name = format!("{ada}/a");
    for text in ["one", "two"] {
        kept.write(&format!("kept/{name}"), text).await;
    }
    let versions = kept.versions(&name).await;
    let ask = async |method, path: &str, token: &str, body| {
        kept.app.storage(method, path, token, body).await
    };
    let all = json!({ "prefixes": [name, { "path": name, "versionId": versions[1].0 }] });
    assert_eq!(said(&ask("DELETE", "/object/kept", &stranger, all.clone()).await), json!([]));
    let body = moving(&name, &format!("{ada}/b"), json!({}));
    let refusals = [ask("POST", "/object/move", &stranger, body.clone()).await];
    assert_eq!(refusal(&refusals[0]), refused("404", "NoSuchKey"));
    let elsewhere = moving(&name, "elsewhere", json!({}));
    let refusal_ = refusal(&ask("POST", "/object/move", &token, elsewhere).await);
    assert_eq!(refusal_, refused("403", "AccessDenied"));
    // Nor do they hear of what is there.
    kept.write("kept/hidden", "x").await;
    let hidden = moving(&name, "hidden", json!({}));
    let refusal_ = refusal(&ask("POST", "/object/move", &token, hidden).await);
    assert_eq!(refusal_, refused("403", "AccessDenied"));
    said(
        &kept
            .ask(
                "DELETE",
                "/object/kept",
                json!({ "prefixes": [{
        "path": "hidden", "versionId": kept.versions("hidden").await[0].0,
    }] }),
            )
            .await,
    );
    assert_eq!((kept.are(&name).await, kept.app.files()), (vec!["current", "old"], 2));

    // To see it is not to remove it.
    kept.app
        .database
        .run("create policy seen on storage.objects for select to authenticated using (bucket_id = 'kept')")
        .await;
    let seen = ask("POST", "/object/move", &stranger, body).await;
    assert_eq!(refusal(&seen), refused("404", "NoSuchKey"));

    assert_eq!(
        said(&ask("DELETE", "/object/kept", &token, all).await).as_array().unwrap().len(),
        2
    );
    assert_eq!((kept.are(&name).await, kept.app.files()), (vec!["removed", "old"], 1));
}

#[tokio::test]
async fn removes_versions_whose_time_is_over() {
    let kept = kept().await;
    for text in ["one", "two", "three", "four", "five"] {
        kept.write("kept/a", text).await;
        kept.write("kept/b", text).await;
    }
    said(&kept.ask("DELETE", "/object/kept/b", json!({})).await);
    let days = |status: &str, days: i64, newer: Value| {
        let mut rule = json!({
            "status": status, "filter": {}, "noncurrentVersionExpiration": { "noncurrentDays": days },
        });
        if newer.is_i64() {
            rule["noncurrentVersionExpiration"]["newerNoncurrentVersions"] = newer;
        }
        rule
    };
    let rules = json!({ "rules": [
        days("Enabled", 2, json!(1)), days("Enabled", 5, json!(null)), days("Disabled", 1, json!(null)),
        // Before there was time, here and in the database.
        days("Enabled", 2147483647, json!(null)),
        days("Enabled", 10_000_000, json!(null)),
    ] });
    said(&kept.ask("PUT", "/bucket/kept/lifecycle", rules).await);
    // The latest of the old ones is from three days ago, one before it from four, and so on.
    kept.app
        .database
        .run(
            "update storage.objects it set archived_at = now() - make_interval(days => age::int) from (
               select id, 2 + row_number() over (partition by name order by archived_at desc) as age
               from storage.objects where archived_at is not null
             ) old where it.id = old.id",
        )
        .await;
    let mut config = config(kept.app.database.service_url.as_str());
    config.storage_dir = kept.app.storage.path().into();
    // It looks as it starts.
    let _other = Umber::new(config).unwrap().router();
    until(async || kept.app.files() == 3).await;
    assert_eq!(kept.are("a").await, ["current", "old"]);
    assert_eq!(kept.are("b").await, ["removed", "old"]);
    assert_eq!(kept.read("kept/a").await, "five");
}

#[tokio::test]
async fn removes_nothing_once_the_rules_are_withdrawn() {
    let kept = kept().await;
    for text in ["one", "two"] {
        kept.write("kept/a", text).await;
    }
    kept.app
        .database
        .run("update storage.objects set archived_at = now() - interval '9 days' where archived_at is not null")
        .await;
    let path = "/bucket/kept/lifecycle";
    let rule = json!({
        "status": "Enabled", "filter": {}, "noncurrentVersionExpiration": { "noncurrentDays": 1 },
    });
    said(&kept.ask("PUT", path, json!({ "rules": [rule] })).await);
    let lock = |call| format!("select pg_catalog.{call}(pg_catalog.hashtextextended('kept/a', 0))");
    let mut writer = PgConnection::connect(kept.app.database.admin_url.as_str()).await.unwrap();
    writer.execute(AssertSqlSafe(lock("pg_advisory_lock"))).await.unwrap();
    let mut config = config(kept.app.database.service_url.as_str());
    config.storage_dir = kept.app.storage.path().into();
    let _other = Umber::new(config).unwrap().router();
    let waiting = "(select count(*) from pg_locks where locktype = 'advisory' and not granted
        and database = (select oid from pg_database where datname = current_database()))";
    until(async || kept.app.database.scalar(waiting).await == 1).await;
    said(&kept.ask("DELETE", path, json!({})).await);
    writer.execute(AssertSqlSafe(lock("pg_advisory_unlock"))).await.unwrap();
    until(async || kept.app.database.scalar(waiting).await == 0).await;
    assert_eq!((kept.are("a").await, kept.app.files()), (vec!["current", "old"], 2));
}

#[tokio::test]
async fn sets_lifecycles_beside_storage_api() {
    let kept = kept().await;
    let (_, token) = kept.app.user().await;
    // As its triggers have it.
    kept.app
        .database
        .run(
            "create function renewed() returns trigger language plpgsql as $$ begin
               if (new.lifecycle_configuration is not distinct from old.lifecycle_configuration)
                 <> (new.lifecycle_configuration_generation is not distinct from old.lifecycle_configuration_generation)
               then raise 'a changed lifecycle policy requires a new non-null generation'; end if;
               return new;
             end $$;
             create trigger renewed before update on storage.buckets for each row execute function renewed();
             create function service_only() returns trigger language plpgsql as $$ begin
               if current_user <> 'service_role' then raise 'service only' using errcode = 'PST01'; end if;
               return null;
             end $$;
             create trigger service_only after update on storage.buckets
               for each row execute function service_only();
             create policy keepers on storage.buckets for all to authenticated using (id = 'kept')",
        )
        .await;
    let rule = json!({
        "status": "Enabled", "filter": {}, "noncurrentVersionExpiration": { "noncurrentDays": 1 },
    });
    let rules = json!({ "rules": [rule] });
    let ask = async |method, bucket, body| {
        kept.app.storage(method, &format!("/bucket/{bucket}/lifecycle"), &token, body).await
    };
    for _ in 0..2 {
        said(&ask("PUT", "kept", rules.clone()).await);
    }
    said(&ask("GET", "kept", json!({})).await);
    assert_eq!(refusal(&ask("PUT", "open", rules).await), refused("404", "NoSuchBucket"));
    said(&ask("DELETE", "kept", json!({})).await);
}

#[tokio::test]
async fn takes_no_name_that_is_free() {
    let kept = kept().await;
    kept.app
        .database
        .run(
            "create policy theirs on storage.objects for delete to authenticated
               using (owner_id = (select auth.uid()::text))",
        )
        .await;
    let (_, stranger) = kept.app.user().await;
    let names = json!({ "prefixes": ["ada/a"] });
    let gone = kept.app.storage("DELETE", "/object/kept", &stranger, names).await;
    assert_eq!((said(&gone), kept.are("ada/a").await), (json!([]), vec![]));

    let many = json!({ "prefixes": vec!["a"; 1001] });
    let many = kept.ask("DELETE", "/object/kept", many).await;
    assert_eq!(refusal(&many), refused("400", "InvalidRequest"));
}

#[tokio::test]
async fn holds_no_lifecycle_it_would_not_carry_out() {
    let kept = kept().await;
    let path = "/bucket/kept/lifecycle";
    let rule = json!({
        "status": "Enabled", "filter": {}, "noncurrentVersionExpiration": { "noncurrentDays": 3.0 },
    });
    let with = |field: &str, value: Value| {
        let mut rule = rule.clone();
        rule[field] = value;
        json!([rule])
    };
    for (rules, message) in [
        (json!({}), "body/rules must be array"),
        (json!([1]), "body/rules/0 must be object"),
        (json!(vec![&rule; 1001]), "body/rules must NOT have more than 1000 items"),
        (with("id", json!(1)), "body/rules/0/id must be string"),
        (with("filter", json!("")), "body/rules/0/filter must be object"),
        (
            with("noncurrentVersionExpiration", json!(3)),
            "body/rules/0/noncurrentVersionExpiration must be object",
        ),
        (
            with(
                "noncurrentVersionExpiration",
                json!({ "noncurrentDays": 1, "newerNoncurrentVersions": 0 }),
            ),
            "'NewerNoncurrentVersions' for NoncurrentVersionExpiration action must be an integer between 1 and 100",
        ),
    ] {
        let answer = kept.ask("PUT", path, json!({ "rules": rules })).await;
        assert_eq!(answer.json()["message"], message);
    }
    let expiring = |days| with("noncurrentVersionExpiration", json!({ "noncurrentDays": days }));
    for rules in [
        with("id", json!("a".repeat(256))),
        with("id", json!("\u{1}")),
        expiring(1_u64 << 31),
        expiring(0),
        json!([with("id", json!("a"))[0], with("id", json!("a"))[0]]),
    ] {
        let answer = kept.ask("PUT", path, json!({ "rules": rules })).await;
        assert_eq!(refusal(&answer), refused("400", "InvalidParameter"));
    }
    let taken = "rule-cebc76840068ad8a47824d01d6784d5b88614b3ca4e7e8203353f7f025437664";
    let named = with("id", json!(taken))[0].clone();
    let answer = said(&kept.ask("PUT", path, json!({ "rules": [rule, named] })).await);
    assert_eq!(answer["rules"][0]["id"], format!("{taken}-1"));
    assert_eq!(said(&kept.ask("GET", path, json!({})).await), answer);
    said(&kept.ask("DELETE", path, json!({})).await);
    let none = kept.ask("GET", path, json!({})).await;
    assert_eq!(refusal(&none), refused("404", "NoSuchLifecycleConfiguration"));
    let none = kept.ask("GET", "/bucket/none/lifecycle", json!({})).await;
    assert_eq!(refusal(&none), refused("404", "NoSuchBucket"));
}

#[tokio::test]
async fn lists_versions_page_by_page() {
    let kept = kept().await;
    for name in ["a", "b"] {
        for text in ["one", "two"] {
            kept.write(&format!("kept/{name}"), text).await;
        }
    }
    for (order, names) in
        [("asc", ["a", "a old", "b", "b old"]), ("desc", ["b", "b old", "a", "a old"])]
    {
        let mut found = vec![];
        let mut body = json!({
            "limit": 1, "noncurrentVersions": "include", "sortBy": { "column": "name", "order": order },
        });
        loop {
            let page = said(&kept.ask("POST", "/object/list-v2/kept", body.clone()).await);
            let row = &page["objects"][0];
            let old = if row["archived_at"].is_null() { "" } else { " old" };
            found.push(format!("{}{old}", row["name"].as_str().unwrap()));
            if page["hasNext"] == false {
                break;
            }
            body["cursor"] = page["nextCursor"].clone();
        }
        assert_eq!(found, names);
    }
    said(&kept.ask("DELETE", "/object/kept/b", json!({})).await);
    let markers = json!({ "deleteMarkers": "only" });
    let markers = said(&kept.ask("POST", "/object/list-v2/kept", markers).await);
    assert_eq!(markers["objects"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn searches_versions_in_sql() {
    let kept = kept().await;
    for name in ["a", "f/x", "f/y"] {
        for text in ["one", "two"] {
            kept.write(&format!("kept/{name}"), text).await;
        }
    }
    said(&kept.ask("DELETE", "/object/kept/f/x", json!({})).await);
    let found = async |call: &str| {
        let is = "name || case when archived_at is null then '' else ' old' end
          || case when is_delete_marker then ' removed' else '' end";
        kept.app.database.scalar(&format!("select array_agg({is} order by at) from {call} with ordinality it
          (name, id, updated_at, created_at, last_accessed_at, metadata, version, archived_at, is_delete_marker, is_versioned, at)")).await
    };
    let all = "noncurrent_versions => 'include', delete_markers => 'include'";
    for (more, names) in [
        ("prefix => ''", json!(["a", "f"])),
        ("prefix => 'f/'", json!(["y"])),
        (&*format!("prefix => 'f/', {all}"), json!(["x removed", "x old", "x old", "y", "y old"])),
        ("prefix => 'f/', noncurrent_versions => 'only'", json!(["x old", "x old", "y old"])),
        ("prefix => 'f/', delete_markers => 'only'", json!(["x removed"])),
    ] {
        let levels = if more.contains("f/") { 2 } else { 1 };
        let call = format!("storage.search(bucketname => 'kept', levels => {levels}, {more})");
        assert_eq!(found(&call).await, names, "{more}");
    }
    let sizes = "select array_agg(size order by size) from storage.get_size_by_bucket";
    let size = async |more: &str| kept.app.database.scalar(&format!("{sizes}({more})")).await;
    assert_eq!(size("").await, json!([18]));
    assert_eq!(size("'exclude', 'exclude'").await, json!([6]));
    assert_eq!(size("'only'").await, json!([12]));

    // Page by page, each from where the one before it ended.
    for (sort, expected) in [
        ("'name', 'asc'", ["x removed", "x old", "x old", "y", "y old"]),
        ("'name', 'desc'", ["y", "y old", "x removed", "x old", "x old"]),
        ("'created_at', 'asc'", ["x old", "x old", "y old", "y", "x removed"]),
        ("'created_at', 'desc'", ["x removed", "y", "y old", "x old", "x old"]),
    ] {
        let mut names = vec![];
        let mut after = "''".to_owned();
        let mut more = String::new();
        loop {
            let (by, order) = sort.split_once(", ").unwrap();
            let page = format!(
                "select to_jsonb(it) from storage.search_v2(prefix => 'f/', bucket_name => 'kept', limits => 1, levels => 2,
                   start_after => {after}, sort_column => {by}, sort_order => {order}, {all} {more}) it"
            );
            let row = kept.app.database.scalar(&page).await;
            let Some(name) = row["name"].as_str() else { break };
            let old = if row["archived_at"].is_null() { "" } else { " old" };
            let marker = if row["is_delete_marker"] == true { " removed" } else { "" };
            names.push(format!("{}{old}{marker}", row["key"].as_str().unwrap()));
            after = format!("'{name}'");
            let archived = match row["archived_at"].as_str() {
                Some(at) => format!("date_trunc('milliseconds', '{at}'::timestamptz)"),
                None => "null".into(),
            };
            more = format!(
                ", sort_column_after => {}, start_after_version => {}, start_after_archived_at => {archived},
                 start_after_is_continuation => true",
                row["created_at"].to_string().replace('"', "'"),
                row["version"].to_string().replace('"', "'"),
            );
        }
        assert_eq!(names, expected, "{sort}");
    }
}
