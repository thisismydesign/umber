use std::io::Error;

use axum::body::Body;
use axum::http::StatusCode;
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use umber::{Config, S3Key};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY, sign};

/// The status and the answer, or what is wrong.
fn said(answer: &Answer) -> (u16, Value) {
    let status = answer.status.as_u16();
    if answer.bytes.is_empty() {
        return (status, Value::Null);
    }
    let body = answer.json();
    let problem = |body: &Value| json!(format!("{}: {}", body["code"], body["message"]));
    (status, if answer.status == StatusCode::OK { body } else { problem(&body) })
}

struct Vectors(App);

impl Vectors {
    async fn ask(&self, action: &str, body: Value) -> (u16, Value) {
        let call = self.0.call("POST", &format!("/storage/v1/vector/{action}"));
        said(&call.key(SECRET_KEY).json(body).send().await)
    }

    /// About the index `docs` in the bucket `b`.
    async fn docs(&self, action: &str, mut more: Value) -> (u16, Value) {
        for (name, value) in [("vectorBucketName", "b"), ("indexName", "docs")] {
            if more.get(name).is_none() {
                more[name] = json!(value);
            }
        }
        self.ask(action, more).await
    }

    async fn refuses(&self, action: &str, more: Value, problem: &str) {
        let (status, said) = self.docs(action, more.clone()).await;
        let said = said.as_str().unwrap_or_default().replace('"', "");
        assert!(status == 400 && said.contains(problem), "{action} {more}: {status} {said}");
    }

    async fn found(&self, filter: Value) -> String {
        let query = json!({ "queryVector": { "float32": [1, 0] }, "topK": 9, "filter": filter });
        let (status, found) = self.docs("QueryVectors", query).await;
        assert_eq!(status, 200, "{found}");
        found["vectors"].as_array().unwrap().iter().map(|it| it["key"].as_str().unwrap()).collect()
    }
}

/// With an index of three vectors in it.
async fn vectors() -> Vectors {
    let configure = |config: &mut Config| {
        config.s3_key = Some(S3Key { id: "id".into(), secret: "a secret for tests".into() });
    };
    let vectors = Vectors(App::with(configure, |app| app).await);
    assert_eq!(vectors.docs("CreateVectorBucket", json!({})).await, (200, Value::Null));
    let index = json!({
        "dataType": "float32", "dimension": 2, "distanceMetric": "cosine",
        "metadataConfiguration": { "nonFilterableMetadataKeys": ["raw"] },
    });
    assert_eq!(vectors.docs("CreateIndex", index).await, (200, Value::Null));
    let given = json!({ "vectors": [
        { "key": "a", "data": { "float32": [1, 0] }, "metadata": { "n": 1, "tags": ["p", "q"], "raw": "x" } },
        { "key": "b", "data": { "float32": [1, 1] }, "metadata": { "n": 2.5, "kind": "y" } },
        { "key": "c", "data": { "float32": [0, 1] } },
    ]});
    assert_eq!(vectors.docs("PutVectors", given).await, (200, json!({})));
    vectors
}

#[tokio::test]
async fn keeps_vectors_and_finds_the_nearest() {
    let vectors = vectors().await;
    let near = json!({
        "queryVector": { "float32": [1, 0] }, "topK": 2, "returnDistance": true, "returnMetadata": true,
        "filter": { "n": { "$exists": true } },
    });
    let (_, mut found) = vectors.docs("QueryVectors", near).await;
    let distance = found["vectors"][1]["distance"].take().as_f64().unwrap();
    assert!((distance - 0.2929).abs() < 0.001);
    let expected = json!({ "distanceMetric": "cosine", "vectors": [
        { "key": "a", "distance": 0.0, "metadata": { "n": 1, "tags": ["p", "q"], "raw": "x" } },
        { "key": "b", "distance": null, "metadata": { "n": 2.5, "kind": "y" } },
    ]});
    assert_eq!(found, expected);

    let (_, page) = vectors.docs("ListVectors", json!({ "maxResults": 2 })).await;
    assert_eq!(page, json!({ "vectors": [{ "key": "a" }, { "key": "b" }], "nextToken": "b" }));
    let next = json!({ "nextToken": "b", "returnData": true, "returnMetadata": true });
    let (_, page) = vectors.docs("ListVectors", next).await;
    let last = json!({ "key": "c", "data": { "float32": [0, 1] }, "metadata": {} });
    assert_eq!(page, json!({ "vectors": [last] }));
    let mut all = 0;
    for segment in 0..2 {
        let part = json!({ "segmentCount": 2, "segmentIndex": segment });
        all += vectors.docs("ListVectors", part).await.1["vectors"].as_array().unwrap().len();
    }
    assert_eq!(all, 3);

    assert_eq!(vectors.docs("DeleteVectors", json!({ "keys": ["a", "z"] })).await.0, 200);
    let left = vectors.docs("GetVectors", json!({ "keys": ["a", "b"] })).await;
    assert_eq!(left, (200, json!({ "vectors": [{ "key": "b" }] })));
}

#[tokio::test]
async fn finds_by_metadata() {
    let vectors = vectors().await;
    for (filter, keys) in [
        (json!({ "n": 1 }), "a"),
        (json!({ "tags": "p" }), "a"),
        (json!({ "tags": { "$ne": "p" } }), ""),
        (json!({ "n": { "$ne": 1 } }), "b"),
        (json!({ "tags": { "$in": ["z", "q"] } }), "a"),
        (json!({ "tags": { "$nin": ["z"] } }), "a"),
        (json!({ "n": { "$gt": 1, "$lt": 3 } }), "b"),
        (json!({ "n": { "$gte": 1, "$lte": 1 } }), "a"),
        (json!({ "kind": { "$gt": 1 } }), ""),
        (json!({ "n": { "$exists": false } }), "c"),
        (json!({ "$or": [{ "n": 1 }, { "$and": [{ "kind": "y" }, { "n": 2.5 }] }] }), "ab"),
        (json!({ "n": 2.5, "kind": "y" }), "b"),
        (json!({ "'); drop table storage.objects; --": 1 }), ""),
    ] {
        assert_eq!(vectors.found(filter.clone()).await, keys, "{filter}");
    }
    for (filter, problem) in [
        (json!("x"), "body/filter must be object"),
        (json!({}), "Filter must contain at least one clause"),
        (json!({ "raw": "x" }), "Metadata key \\raw\\ is configured as non-filterable"),
        (json!({ "$and": [] }), "body/filter must have $and or $or by itself"),
        (json!({ "$or": [{ "n": 1 }], "n": 1 }), "body/filter must have $and or $or by itself"),
        (json!({ "n": { "$like": 1 } }), "body/filter/n must be text"),
        (json!({ "n": {} }), "body/filter/n must be text"),
        (json!({ "n": { "$in": [null] } }), "body/filter/n must be text"),
    ] {
        let query = json!({ "queryVector": { "float32": [1, 0] }, "topK": 9, "filter": filter });
        vectors.refuses("QueryVectors", query, problem).await;
    }
}

#[tokio::test]
async fn lists_buckets_and_indexes() {
    let vectors = vectors().await;
    let told = |answer: (u16, Value), field: &str, name: &str| {
        let all = answer.1[field].as_array().unwrap().clone();
        assert!(all.iter().all(|it| it["creationTime"].is_i64()));
        let names: Vec<_> = all.iter().map(|it| it[name].as_str().unwrap().to_owned()).collect();
        (names.join(","), answer.1["nextToken"].clone())
    };
    assert_eq!(vectors.ask("CreateVectorBucket", json!({ "vectorBucketName": "c" })).await.0, 200);
    let first = vectors.ask("ListVectorBuckets", json!({ "maxResults": 1 })).await;
    assert_eq!(told(first, "vectorBuckets", "vectorBucketName"), ("b".into(), json!("b")));
    let rest = vectors.ask("ListVectorBuckets", json!({ "nextToken": "b" })).await;
    assert_eq!(told(rest, "vectorBuckets", "vectorBucketName"), ("c".into(), Value::Null));
    let (_, bucket) = vectors.docs("GetVectorBucket", json!({})).await;
    assert_eq!(bucket["vectorBucket"]["vectorBucketName"], "b");

    let flat = json!({
        "indexName": "flat", "dataType": "float32", "dimension": 2, "distanceMetric": "euclidean",
    });
    assert_eq!(vectors.docs("CreateIndex", flat).await.0, 200);
    let listed = vectors.docs("ListIndexes", json!({ "prefix": "d" })).await;
    assert_eq!(told(listed, "indexes", "indexName"), ("docs".into(), Value::Null));
    let (_, mut index) = vectors.docs("GetIndex", json!({ "indexName": "flat" })).await;
    assert!(index["index"]["creationTime"].take().is_i64());
    let expected = json!({
        "indexName": "flat", "vectorBucketName": "b", "dataType": "float32", "dimension": 2,
        "distanceMetric": "euclidean", "creationTime": null,
    });
    assert_eq!(index["index"], expected);
    let point =
        json!({ "indexName": "flat", "vectors": [{ "key": "a", "data": { "float32": [3, 4] } }] });
    vectors.docs("PutVectors", point).await;
    let query = json!({
        "indexName": "flat", "queryVector": { "float32": [0, 0] }, "topK": 1, "returnDistance": true,
    });
    let (_, found) = vectors.docs("QueryVectors", query).await;
    assert_eq!(found["vectors"], json!([{ "key": "a", "distance": 5.0 }]));

    vectors.refuses("DeleteVectorBucket", json!({}), "Vector Bucket \\b\\ not empty").await;
    for index in ["docs", "flat"] {
        assert_eq!(vectors.docs("DeleteIndex", json!({ "indexName": index })).await.0, 200);
    }
    assert_eq!(vectors.docs("DeleteVectorBucket", json!({})).await, (200, Value::Null));
    let tables = "select count(*) from pg_tables where schemaname = 'storage_vectors'";
    assert_eq!(vectors.0.database.scalar(tables).await, 0);
    assert_eq!(vectors.docs("GetVectorBucket", json!({})).await.0, 404);
    assert_eq!(vectors.docs("GetIndex", json!({})).await.0, 404);
}

#[tokio::test]
async fn refuses_what_it_could_not_keep() {
    let vectors = vectors().await;
    let index = |more: Value| {
        let mut index = json!({ "indexName": "new", "dataType": "float32", "dimension": 2, "distanceMetric": "cosine" });
        index.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        index
    };
    for (more, problem) in [
        (json!({ "dataType": "float64" }), "body/dataType must be equal to one of"),
        (json!({ "dimension": null }), "body must have required property 'dimension'"),
        (json!({ "dimension": 4097 }), "body/dimension must be <= 4096"),
        (json!({ "dimension": 4001 }), "dimension must be an integer in [1, 4000]"),
        (json!({ "distanceMetric": null }), "body must have required property 'distanceMetric'"),
        (json!({ "indexName": "A" }), "body/indexName must have 3 to 45 characters"),
        (
            json!({ "metadataConfiguration": { "nonFilterableMetadataKeys": [] } }),
            "1 to 10 different",
        ),
    ] {
        vectors.refuses("CreateIndex", index(more), problem).await;
    }
    let taken = vectors.docs("CreateIndex", index(json!({ "indexName": "docs" }))).await;
    assert_eq!(taken.0, 409);
    let taken = vectors.docs("CreateVectorBucket", json!({})).await;
    assert_eq!(
        taken,
        (409, json!("\"ConflictException\": \"vector bucket \\\"b\\\" already exists\""))
    );
    let nowhere = vectors.docs("CreateIndex", index(json!({ "vectorBucketName": "none" }))).await;
    assert_eq!(nowhere, (404, json!("\"NotFoundException\": \"resource \\\"none\\\" not found\"")));

    let one = |more: Value| {
        let mut one = json!({ "key": "e", "data": { "float32": [1, 2] } });
        one.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        one
    };
    let many: Value =
        (0..51).map(|n| (n.to_string(), json!(n))).collect::<serde_json::Map<_, _>>().into();
    for (given, problem) in [
        (json!([]), "body/vectors must have 1 to 500 items"),
        (json!([one(json!({})), one(json!({}))]), "must not contain duplicate keys"),
        (json!([one(json!({ "key": null }))]), "body/vectors/0 must have required property 'key'"),
        (json!([one(json!({ "key": "" }))]), "body/vectors/0/key must have 1 to 1024 characters"),
        (json!([one(json!({ "data": {} }))]), "body/vectors/0/data/float32 must be a list"),
        (json!([one(json!({ "data": { "float32": [1] } }))]), "expected 2 dimensions, not 1"),
        (json!([one(json!({ "data": { "float32": [1, 7e9] } }))]), "out of range for type halfvec"),
        (json!([one(json!({ "metadata": 1 }))]), "body/vectors/0/metadata must be object"),
        (json!([one(json!({ "metadata": { "a": [[]] } }))]), "body/vectors/0/metadata/a must be"),
        (json!([one(json!({ "metadata": many }))]), "at most 50 keys"),
        (json!([one(json!({ "metadata": { "a": "x".repeat(2048) } }))]), "at most 2048 bytes"),
        (json!([one(json!({ "metadata": { "raw": "x".repeat(40960) } }))]), "at most 40960 bytes"),
    ] {
        vectors.refuses("PutVectors", json!({ "vectors": given }), problem).await;
    }
    for (action, more, problem) in [
        ("GetVectors", json!({ "keys": [] }), "body/keys must have 1 to 100 items"),
        ("DeleteVectors", json!({ "keys": ["x".repeat(1025)] }), "body/keys must have 1 to 1024"),
        ("ListVectors", json!({ "segmentCount": 2 }), "must be provided together"),
        ("ListVectors", json!({ "segmentCount": 2, "segmentIndex": 2 }), "less than segmentCount"),
        (
            "QueryVectors",
            json!({ "topK": 1 }),
            "body/queryVector/float32 must be a list of numbers",
        ),
        ("QueryVectors", json!({ "queryVector": { "float32": [1, 0] } }), "property 'topK'"),
        (
            "QueryVectors",
            json!({ "queryVector": { "float32": [1, 0] }, "topK": 101 }),
            "in [1, 100]",
        ),
        (
            "QueryVectors",
            json!({ "queryVector": { "float32": [1, 0] }, "topK": 1, "nextToken": "a" }),
            "pagination is not supported",
        ),
        ("QueryVectors", json!({ "queryVector": { "float32": [1] }, "topK": 1 }), " dimensions"),
        (
            "QueryVectors",
            json!({ "queryVector": { "float32": vec![1; 16001] }, "topK": 1 }),
            "more than 16000 dimensions",
        ),
        ("QueryVectors", json!({ "filters": {} }), "body must NOT have additional properties"),
        (
            "QueryVectors",
            json!({ "queryVector": { "float64": [1] } }),
            "body/queryVector must NOT have additional",
        ),
    ] {
        vectors.refuses(action, more, problem).await;
    }
    assert_eq!(vectors.docs("Nothing", json!({})).await.0, 404);
}

#[tokio::test]
async fn says_when_the_database_lacks_something() {
    let vectors = vectors().await;
    let database = &vectors.0.database;
    let keys = json!({ "keys": ["a"] });
    database.run("alter table storage.buckets_vectors disable trigger all").await;
    database.run("revoke delete on storage.buckets_vectors from service_role").await;
    assert_eq!(vectors.docs("DeleteVectorBucket", json!({})).await.0, 403);
    let every = "do $$ declare it text; begin
        for it in select tablename from pg_tables where schemaname = 'storage_vectors' loop
          execute format('ACT', it);
        end loop; end $$";
    let act = |act: &str| every.replace("ACT", act);
    database.run(&act("revoke all on storage_vectors.%I from service_role")).await;
    assert_eq!(vectors.docs("GetVectors", keys.clone()).await.0, 403);
    // As with rows that were brought here, and vectors that were not.
    database.run(&act("drop table storage_vectors.%I")).await;
    let gone = (404, json!("\"NotFoundException\": \"resource \\\"docs\\\" not found\""));
    assert_eq!(vectors.docs("GetVectors", keys).await, gone);
    assert_eq!(vectors.docs("DeleteIndex", json!({})).await.0, 200);

    let without = "create or replace function storage_vectors.prepare() returns boolean
        language sql as 'select false'";
    database.run(without).await;
    let index = json!({ "dataType": "float32", "dimension": 2, "distanceMetric": "cosine" });
    let (status, problem) = vectors.docs("CreateIndex", index).await;
    assert!(status == 501 && problem.to_string().contains("pgvector 0.7"), "{problem}");
    assert_eq!(vectors.docs("GetIndex", json!({})).await.0, 404);
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Signed for Amazon's service for vectors, whose clients need not say the hash of what they send.
fn signed(body: &str, secret: &str) -> (String, String) {
    let mac = |key: &[u8], text: &str| {
        let mac = Hmac::<Sha256>::new_from_slice(key).unwrap().chain_update(text);
        mac.finalize().into_bytes().to_vec()
    };
    let at = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let day = &at[..8];
    let hash = |text: &str| hex(&Sha256::digest(text));
    let request = format!(
        "POST\n/storage/v1/vector/ListVectorBuckets\n\nhost:localhost\nx-amz-date:{at}\n\nhost;x-amz-date\n{}",
        hash(body)
    );
    let scope = format!("{day}/local/s3vectors/aws4_request");
    let key = mac(format!("AWS4{secret}").as_bytes(), day);
    let key = ["local", "s3vectors", "aws4_request"].iter().fold(key, |key, it| mac(&key, it));
    let text = format!("AWS4-HMAC-SHA256\n{at}\n{scope}\n{}", hash(&request));
    let signature = hex(&mac(&key, &text));
    let head = format!(
        "AWS4-HMAC-SHA256 Credential=id/{scope}, SignedHeaders=host;x-amz-date, Signature={signature}"
    );
    (at, head)
}

#[tokio::test]
async fn admits_secret_keys_and_the_s3_key() {
    let vectors = vectors().await;
    let list = || vectors.0.call("POST", "/storage/v1/vector/ListVectorBuckets");
    let ada = sign(json!({ "role": "authenticated" }));
    for call in [list().key(PUBLISHABLE_KEY), list().token(&ada)] {
        assert_eq!(call.json(json!({})).send().await.status, 403);
    }
    let broken = list().key(SECRET_KEY).header("content-type", "application/json").body("{");
    assert_eq!(broken.send().await.status, 400);
    let long = list().key(SECRET_KEY).body(vec![b' '; 20 * 1024 * 1024 + 1]);
    assert_eq!(long.send().await.status, 413);
    assert_eq!(list().json(json!({})).send().await.status, 401);

    let body = r#"{"maxResults":1}"#;
    for (secret, sent, status) in [
        ("a secret for tests", body, 200),
        ("a secret for tests", "{}", 403),
        ("another", body, 403),
    ] {
        let (at, head) = signed(body, secret);
        let call = list().header("x-amz-date", &at).header("authorization", &head);
        let call = call.header("host", "localhost").body(sent);
        assert_eq!(call.send().await.status, status, "{secret} {sent}");
    }
    // Nobody waits for the contents of a request that nobody can have signed. What is left of it is read out.
    tokio::time::pause();
    let nobodys = signed(body, "another").1.replace("=id/", "=me/");
    let (at, session) = signed(body, PUBLISHABLE_KEY);
    for (head, token) in [(&nobodys, None), (&session, Some("no token")), (&session, Some(&*ada))] {
        let endless = Body::from_stream(futures_util::stream::pending::<Result<&str, Error>>());
        let call = list().header("x-amz-date", &at).header("authorization", head);
        let call = call.header("host", "localhost");
        let Some(token) = token else {
            assert_eq!(call.body(endless).send().await.status, 403);
            continue;
        };
        let call = call.header("x-amz-security-token", token);
        let whole = if token == ada { body.into() } else { endless };
        assert_eq!(call.body(whole).send().await.status, 403);
    }
    tokio::time::resume();
    // What the head says of the contents is held against them.
    let (at, head) = signed(body, "a secret for tests");
    let call = list().header("x-amz-date", &at).header("authorization", &head);
    let call = call.header("host", "localhost").header("x-amz-content-sha256", "UNSIGNED-PAYLOAD");
    assert_eq!(call.body(body).send().await.status, 403);
}
