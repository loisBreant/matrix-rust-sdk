//! Filow patch 10: `Room::keep_relations_in_ciphertext`. In a marked room, a
//! reaction or a plain reply leaves with no relation in its clear envelope,
//! as MSC4392 has it; edits keep theirs; an unmarked room is unchanged.

use matrix_sdk::{Client, test_utils::mocks::MatrixMockServer};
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
    Mock, ResponseTemplate,
    matchers::{method, path_regex},
};

/// Alice and Bob, both with a device each other knows, in two encrypted
/// rooms.
async fn alice_in_rooms(server: &MatrixMockServer, rooms: &[&RoomId]) -> Client {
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
    alice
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
