//! Filow patch 13: `Room::seal`. Events are encrypted and none is sent; they
//! share a Megolm session no other event uses, given only to those a send
//! would give it to; a room not known to be encrypted seals nothing; and a
//! seal dropped half way limits no later key.

use std::{sync::Arc, time::Duration};

use matrix_sdk::{
    Client, Error, Room, encryption::RoomKeyRecipientBinding, test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    EventEncryptionAlgorithm, RoomId, RoomVersionId, event_id,
    events::{
        AnyMessageLikeEventContent,
        room::{encryption::RoomEncryptionEventContent, message::RoomMessageEventContent},
    },
    room_id,
    serde::Raw,
    uint,
};
use serde_json::{Value, json};
use wiremock::{
    Mock, Request, Respond, ResponseTemplate,
    matchers::{method, path_regex},
};

/// Alice and Bob, both with a device each other knows, in one room.
async fn alice_and_bob(
    server: &MatrixMockServer,
    room_id: &RoomId,
    encrypted: bool,
) -> (Client, Client) {
    let mut content = RoomEncryptionEventContent::new(EventEncryptionAlgorithm::MegolmV1AesSha2);
    content.rotation_period_msgs = Some(uint!(100));
    alice_and_bob_with(server, room_id, encrypted.then_some(content)).await
}

/// [`alice_and_bob`], in a room with this encryption, or none.
async fn alice_and_bob_with(
    server: &MatrixMockServer,
    room_id: &RoomId,
    encryption: Option<RoomEncryptionEventContent>,
) -> (Client, Client) {
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    let alice_id = alice.user_id().unwrap().to_owned();
    let bob_id = bob.user_id().unwrap().to_owned();
    let f = EventFactory::new().room(room_id).sender(&alice_id);
    server
        .mock_get_members()
        .ok(vec![f.member(&alice_id).into_raw(), f.member(&bob_id).into_raw()])
        .mount()
        .await;
    server.mock_room_send().ok(event_id!("$sent")).mount().await;
    if encryption.is_none() {
        server.mock_room_state_encryption().expect_any_access_token().plain().mount().await;
    }
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            let mut room = JoinedRoomBuilder::new(room_id)
                .add_state_event(f.create(&alice_id, RoomVersionId::V1))
                .add_state_event(f.member(&alice_id))
                .add_state_event(f.member(&bob_id));
            if let Some(content) = encryption {
                room = room.add_state_event(f.event(content).state_key(""));
            }
            builder.add_joined_room(room);
        })
        .await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/v3/sendToDevice/.*/.*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(server.server())
        .await;
    (alice, bob)
}

fn text(body: &str) -> (&'static str, Raw<AnyMessageLikeEventContent>) {
    let content =
        AnyMessageLikeEventContent::RoomMessage(RoomMessageEventContent::text_plain(body));
    ("m.room.message", Raw::new(&content).unwrap())
}

async fn send(room: &Room, body: &str) {
    room.send(RoomMessageEventContent::text_plain(body)).await.unwrap();
}

fn session_of(content: &Raw<AnyMessageLikeEventContent>) -> String {
    let json: Value = serde_json::from_str(content.json().get()).unwrap();
    assert_eq!(json["algorithm"], "m.megolm.v1.aes-sha2");
    json["session_id"].as_str().unwrap().to_owned()
}

/// The body of every request whose path contains `part`, in order.
async fn bodies(server: &MatrixMockServer, part: &str) -> Vec<Value> {
    server
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path().contains(part))
        .map(|request| serde_json::from_slice(&request.body).unwrap())
        .collect()
}

/// The Megolm session of every event sent so far, in order.
async fn sent_sessions(server: &MatrixMockServer) -> Vec<String> {
    bodies(server, "/send/m.room.encrypted/")
        .await
        .iter()
        .map(|body| body["session_id"].as_str().unwrap().to_owned())
        .collect()
}

async fn keyed(server: &MatrixMockServer, client: &Client) -> bool {
    let user = client.user_id().unwrap();
    bodies(server, "/sendToDevice/m.room.encrypted/")
        .await
        .iter()
        .any(|body| body["messages"].get(user.as_str()).is_some())
}

#[async_test]
async fn test_sealed_events_are_sent_nowhere_and_share_a_session_of_their_own() {
    let room_id = room_id!("!portal:example.org");
    let server = MatrixMockServer::new().await;
    let (alice, bob) = alice_and_bob(&server, room_id, true).await;
    let room = alice.get_room(room_id).unwrap();

    send(&room, "before").await;
    let sealed = room.seal(&[text("tomorrow"), text("the day after")]).await.unwrap();
    let again = room.seal(&[text("next week")]).await.unwrap();
    assert_eq!(bodies(&server, "/send/").await.len(), 1, "a sealed event was sent");
    send(&room, "after").await;

    assert_eq!(sealed.len(), 2);
    for content in sealed.iter().chain(&again) {
        assert!(!content.json().get().contains("tomorrow"));
    }
    let own = session_of(&sealed[0]);
    assert_eq!(session_of(&sealed[1]), own);
    let sent = sent_sessions(&server).await;
    assert_eq!(sent.len(), 2);
    let others = [sent[0].clone(), sent[1].clone(), session_of(&again[0])];
    assert!(!others.contains(&own), "another event uses the sealed session");
    assert!(!sent.contains(&others[2]), "a sent event uses the second sealed session");
    assert!(keyed(&server, &bob).await, "Bob got no key to read them with");
}

#[async_test]
async fn test_a_room_not_known_to_be_encrypted_seals_nothing_and_shares_no_key() {
    let room_id = room_id!("!clear:example.org");
    let server = MatrixMockServer::new().await;
    let (alice, bob) = alice_and_bob(&server, room_id, false).await;
    let room = alice.get_room(room_id).unwrap();

    let refused = room.seal(&[text("in clear")]).await;

    assert!(matches!(refused, Err(Error::SealFailed(_))), "{refused:?}");
    assert!(!keyed(&server, &bob).await);
    assert!(bodies(&server, "/send/").await.is_empty());
}

#[async_test]
async fn test_sealing_nothing_is_refused_and_keeps_the_room_key() {
    let room_id = room_id!("!portal:example.org");
    let server = MatrixMockServer::new().await;
    let (alice, _bob) = alice_and_bob(&server, room_id, true).await;
    let room = alice.get_room(room_id).unwrap();

    send(&room, "one").await;
    assert!(matches!(room.seal(&[]).await, Err(Error::SealFailed(_))));
    send(&room, "two").await;

    let sent = sent_sessions(&server).await;
    assert_eq!(sent[0], sent[1]);
}

#[async_test]
async fn test_a_recipient_the_binding_leaves_out_gets_no_key_to_sealed_events() {
    let room_id = room_id!("!portal:example.org");
    let server = MatrixMockServer::new().await;
    let (alice, bob) = alice_and_bob(&server, room_id, true).await;
    let room = alice.get_room(room_id).unwrap();
    let mut only_alice = RoomKeyRecipientBinding::new();
    only_alice.allow_user(alice.user_id().unwrap().to_owned());
    room.bind_room_key_recipients(only_alice.clone());

    let sealed = room.seal(&[text("not for Bob")]).await.unwrap();

    assert!(!keyed(&server, &bob).await, "Bob was sent the sealed events' key");
    // The control: bound with Bob, the same seal keys him.
    only_alice.allow_user(bob.user_id().unwrap().to_owned());
    room.bind_room_key_recipients(only_alice);
    let with_bob = room.seal(&[text("for Bob")]).await.unwrap();
    assert!(keyed(&server, &bob).await, "the setup never keys Bob");
    assert_ne!(session_of(&sealed[0]), session_of(&with_bob[0]));
}

/// A room that changes its key every two messages cannot seal three under
/// one: nothing is returned, and the key the third made encrypts nothing sent
/// after.
#[async_test]
async fn test_a_seal_the_room_key_does_not_last_for_fails_and_leaves_no_session() {
    let room_id = room_id!("!portal:example.org");
    let server = MatrixMockServer::new().await;
    let mut content = RoomEncryptionEventContent::new(EventEncryptionAlgorithm::MegolmV1AesSha2);
    content.rotation_period_msgs = Some(uint!(2));
    let (alice, _bob) = alice_and_bob_with(&server, room_id, Some(content)).await;
    let room = alice.get_room(room_id).unwrap();
    let shares = async || bodies(&server, "/sendToDevice/m.room.encrypted/").await.len();

    let refused = room.seal(&[text("one"), text("two"), text("three")]).await;

    assert!(matches!(refused, Err(Error::SealFailed(_))), "{refused:?}");
    let before = shares().await;
    assert_eq!(before, 2);
    send(&room, "after").await;
    assert_eq!(shares().await, before + 1, "the failed seal's session was used again");
}

/// Answers a `/sendToDevice` only after a long delay, and says it arrived.
struct HeldShare(Arc<tokio::sync::Notify>);

impl Respond for HeldShare {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        self.0.notify_one();
        ResponseTemplate::new(200).set_body_json(json!({})).set_delay(Duration::from_secs(2))
    }
}

/// The session the dropped seal made may encrypt what it was made for and no
/// more: what is sent next leaves it at once, for one with no limit.
#[async_test]
async fn test_a_seal_dropped_while_its_key_is_shared_limits_no_later_key() {
    let room_id = room_id!("!portal:example.org");
    let server = MatrixMockServer::new().await;
    let (alice, _bob) = alice_and_bob(&server, room_id, true).await;
    let room = alice.get_room(room_id).unwrap();
    let reached = Arc::new(tokio::sync::Notify::new());
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/v3/sendToDevice/.*/.*"))
        .respond_with(HeldShare(reached.clone()))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;

    let events = [text("never")];
    tokio::select! {
        done = room.seal(&events) => panic!("sealed before its key was shared: {done:?}"),
        _ = reached.notified() => {}
    }

    for body in ["one", "two", "three"] {
        send(&room, body).await;
    }
    let sent = sent_sessions(&server).await;
    assert_eq!(sent.len(), 3);
    assert_ne!(sent[0], sent[1], "the dropped seal's session outlived its one message");
    assert_eq!(sent[1], sent[2], "a later key is still limited to one message");
}
