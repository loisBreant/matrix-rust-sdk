//! Filow patch 10: `Room::keep_relations_in_ciphertext`. In a marked room, a
//! reaction or a plain reply leaves with no relation in its clear envelope,
//! as MSC4392 has it; edits keep theirs; an unmarked room is unchanged; and
//! an event encrypted again by patch 3/7's retry is encrypted alike.

use std::{sync::Arc, time::Duration};

use matrix_sdk::{
    Client, encryption::RoomKeyRecipientBinding, test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    RoomId, RoomVersionId, event_id,
    events::{
        reaction::ReactionEventContent,
        relation::{Annotation, InReplyTo, Reply},
        room::message::{Relation, ReplacementMetadata, RoomMessageEventContent},
    },
    owned_event_id, room_id,
};
use serde_json::{Value, json};
use wiremock::{
    Mock, Request, Respond, ResponseTemplate,
    matchers::{method, path_regex},
};

/// Alice and Bob, both with a device each other knows, in two encrypted
/// rooms.
async fn alice_in_rooms(server: &MatrixMockServer, rooms: &[&RoomId]) -> Client {
    alice_and_bob_in_rooms(server, rooms).await.0
}

/// [`alice_in_rooms`], with Bob's client too.
async fn alice_and_bob_in_rooms(server: &MatrixMockServer, rooms: &[&RoomId]) -> (Client, Client) {
    server.mock_crypto_endpoints_preset().await;
    let (alice, bob) = server.set_up_alice_and_bob_for_encryption().await;
    let alice_id = alice.user_id().unwrap().to_owned();
    let bob_id = bob.user_id().unwrap().to_owned();
    // `/members` is answered alike for every room.
    let f = EventFactory::new().room(rooms[0]).sender(&alice_id);
    server
        .mock_get_members()
        .ok(vec![f.member(&alice_id).into_raw(), f.member(&bob_id).into_raw()])
        .mount()
        .await;
    server.mock_room_send().ok(event_id!("$sent")).mount().await;
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/v3/sendToDevice/.*/.*"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .mount(server.server())
        .await;
    server
        .mock_sync()
        .ok_and_run(&alice, |builder| {
            for &room_id in rooms {
                let f = EventFactory::new().room(room_id).sender(&alice_id);
                builder.add_joined_room(
                    JoinedRoomBuilder::new(room_id)
                        .add_state_event(f.create(&alice_id, RoomVersionId::V1))
                        .add_state_event(f.room_encryption())
                        .add_state_event(f.member(&alice_id))
                        .add_state_event(f.member(&bob_id)),
                );
            }
        })
        .await;
    (alice, bob)
}

/// The clear body of every encrypted event sent to `room_id` so far, in
/// order.
async fn sent_envelopes(server: &MatrixMockServer, room_id: &RoomId) -> Vec<(String, Value)> {
    server
        .server()
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| {
            let path = request.url.path();
            path.contains(&format!("/rooms/{room_id}/send/m.room.encrypted/"))
        })
        .map(|request| {
            let body = String::from_utf8(request.body.clone()).unwrap();
            let json = serde_json::from_str(&body).unwrap();
            (body, json)
        })
        .collect()
}

#[async_test]
async fn test_a_marked_room_sends_reactions_and_replies_with_no_clear_relation() {
    let marked = room_id!("!portal:example.org");
    let unmarked = room_id!("!other:example.org");
    let server = MatrixMockServer::new().await;
    let alice = alice_in_rooms(&server, &[marked, unmarked]).await;
    let target = owned_event_id!("$target");
    let reaction = ReactionEventContent::new(Annotation::new(target.clone(), "🦉".to_owned()));
    let mut reply = RoomMessageEventContent::text_plain("on my way");
    reply.relates_to = Some(Relation::Reply(Reply::new(InReplyTo::new(target.clone()))));
    let edit = RoomMessageEventContent::text_plain("fixed")
        .make_replacement(ReplacementMetadata::new(target.clone(), None));

    let room = alice.get_room(marked).unwrap();
    assert!(!room.relations_kept_in_ciphertext());
    room.keep_relations_in_ciphertext();
    assert!(room.relations_kept_in_ciphertext());
    room.send(reaction.clone()).await.unwrap();
    room.send(reply.clone()).await.unwrap();
    room.send(edit.clone()).await.unwrap();
    let other = alice.get_room(unmarked).unwrap();
    assert!(!other.relations_kept_in_ciphertext(), "the mark is per room");
    other.send(reaction).await.unwrap();
    other.send(reply).await.unwrap();

    let sent = sent_envelopes(&server, marked).await;
    assert_eq!(sent.len(), 3);
    for (body, json) in &sent[..2] {
        assert!(json.get("m.relates_to").is_none(), "{body}");
        assert!(!body.contains("$target") && !body.contains("🦉"), "{body}");
    }
    assert_eq!(
        sent[2].1["m.relates_to"],
        json!({ "rel_type": "m.replace", "event_id": "$target" }),
        "an edit keeps its relation in the clear"
    );
    let control = sent_envelopes(&server, unmarked).await;
    assert_eq!(control.len(), 2);
    assert_eq!(
        control[0].1["m.relates_to"],
        json!({ "rel_type": "m.annotation", "event_id": "$target", "key": "🦉" })
    );
    assert_eq!(control[1].1["m.relates_to"], json!({ "m.in_reply_to": { "event_id": "$target" } }));
}

/// Answers the first `/sendToDevice` only after `delay`, and notifies
/// `reached` when it arrives.
struct HeldShare {
    reached: Arc<tokio::sync::Notify>,
    delay: Duration,
}

impl Respond for HeldShare {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        self.reached.notify_one();
        ResponseTemplate::new(200).set_body_json(json!({})).set_delay(self.delay)
    }
}

fn bound_to(users: &[&Client]) -> RoomKeyRecipientBinding {
    let mut binding = RoomKeyRecipientBinding::new();
    for client in users {
        binding.allow_user(client.user_id().unwrap().to_owned());
    }
    binding
}

/// A reaction whose first encryption is refused by patch 7's check (its
/// session went to Bob, whom a later binding leaves out) is encrypted again
/// under a fresh session, and that envelope carries no relation either.
#[async_test]
async fn test_a_reaction_encrypted_again_by_the_retry_keeps_its_relation_hidden() {
    let room_id = room_id!("!portal:example.org");
    let server = MatrixMockServer::new().await;
    let (alice, bob) = alice_and_bob_in_rooms(&server, &[room_id]).await;
    let reached = Arc::new(tokio::sync::Notify::new());
    Mock::given(method("PUT"))
        .and(path_regex(r"^/_matrix/client/v3/sendToDevice/.*/.*"))
        .respond_with(HeldShare { reached: reached.clone(), delay: Duration::from_secs(2) })
        .up_to_n_times(1)
        .with_priority(1)
        .mount(server.server())
        .await;
    let room = alice.get_room(room_id).unwrap();
    room.keep_relations_in_ciphertext();
    let reaction = |key: &str| {
        ReactionEventContent::new(Annotation::new(owned_event_id!("$target"), key.to_owned()))
    };

    // The first reaction's session is shared with Bob; while that share is
    // held, the room is bound without him and a second reaction sent, so the
    // first one's check after encrypting fails and it is encrypted again.
    room.bind_room_key_recipients(bound_to(&[&alice, &bob]));
    let first = room.send(reaction("🦉"));
    let second = async {
        tokio::time::timeout(Duration::from_secs(10), reached.notified())
            .await
            .expect("the first share reached the server");
        room.bind_room_key_recipients(bound_to(&[&alice]));
        room.send(reaction("🐢")).await.unwrap();
    };
    let (first, ()) =
        tokio::time::timeout(Duration::from_secs(30), async { tokio::join!(first, second) })
            .await
            .expect("both sends finish");
    first.unwrap();

    let sent = sent_envelopes(&server, room_id).await;
    assert_eq!(sent.len(), 2, "{sent:?}");
    let sessions: Vec<_> = sent.iter().map(|(_, json)| json["session_id"].clone()).collect();
    for (body, json) in &sent {
        assert!(json.get("m.relates_to").is_none(), "{body}");
        assert!(!body.contains("$target"), "{body}");
    }
    // Both left under the session made after the rebinding: the first was
    // encrypted twice.
    assert_eq!(sessions[0], sessions[1], "{sessions:?}");
}
