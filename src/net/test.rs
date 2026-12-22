use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::select;
use tokio::sync::watch;

use sodiumoxide::crypto::auth;
use sodiumoxide::crypto::sign::ed25519;

use crate::endpoint::*;
use crate::message::*;
use crate::netapp::*;
use crate::peering::*;
use crate::NodeID;

#[tokio::test(flavor = "current_thread")]
#[ignore = "flaky"]
async fn test_with_basic_scheduler() {
	pretty_env_logger::init();
	run_test(19980).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "flaky"]
async fn test_with_threaded_scheduler() {
	run_test(19990).await;
}

async fn run_test(port_base: u16) {
	select! {
		_ = run_test_inner(port_base) => (),
		_ = tokio::time::sleep(Duration::from_secs(20)) => panic!("timeout"),
	}
}

async fn run_test_inner(port_base: u16) {
	let netid = auth::gen_key();

	let (pk1, sk1) = ed25519::gen_keypair();
	let (pk2, sk2) = ed25519::gen_keypair();
	let (pk3, sk3) = ed25519::gen_keypair();

	let addr1: SocketAddr = SocketAddr::new("127.0.0.1".parse().unwrap(), port_base);
	let addr2: SocketAddr = SocketAddr::new("127.0.0.1".parse().unwrap(), port_base + 1);
	let addr3: SocketAddr = SocketAddr::new("127.0.0.1".parse().unwrap(), port_base + 2);

	let (stop_tx, stop_rx) = watch::channel(false);

	let (thread1, _netapp1, peering1) =
		run_netapp(netid.clone(), pk1, sk1, addr1, vec![], stop_rx.clone());
	tokio::time::sleep(Duration::from_secs(2)).await;

	// Connect second node and check it peers with everyone
	let (thread2, _netapp2, peering2) = run_netapp(
		netid.clone(),
		pk2,
		sk2,
		addr2,
		vec![(pk1, addr1)],
		stop_rx.clone(),
	);
	tokio::time::sleep(Duration::from_secs(3)).await;

	let pl1 = peering1.get_peer_list();
	println!("A pl1: {:?}", pl1);
	assert_eq!(pl1.len(), 2);

	let pl2 = peering2.get_peer_list();
	println!("A pl2: {:?}", pl2);
	assert_eq!(pl2.len(), 2);

	// Connect third node and check it peers with everyone
	let (thread3, _netapp3, peering3) =
		run_netapp(netid, pk3, sk3, addr3, vec![(pk2, addr2)], stop_rx.clone());
	tokio::time::sleep(Duration::from_secs(3)).await;

	let pl1 = peering1.get_peer_list();
	println!("B pl1: {:?}", pl1);
	assert_eq!(pl1.len(), 3);

	let pl2 = peering2.get_peer_list();
	println!("B pl2: {:?}", pl2);
	assert_eq!(pl2.len(), 3);

	let pl3 = peering3.get_peer_list();
	println!("B pl3: {:?}", pl3);
	assert_eq!(pl3.len(), 3);

	// Send stop signal and wait for everyone to finish
	stop_tx.send(true).unwrap();
	thread1.await.unwrap();
	thread2.await.unwrap();
	thread3.await.unwrap();
}

fn run_netapp(
	netid: auth::Key,
	_pk: NodeID,
	sk: ed25519::SecretKey,
	listen_addr: SocketAddr,
	bootstrap_peers: Vec<(NodeID, SocketAddr)>,
	must_exit: watch::Receiver<bool>,
) -> (
	tokio::task::JoinHandle<()>,
	Arc<NetApp>,
	Arc<PeeringManager>,
) {
	let netapp = NetApp::new(0u64, netid, sk, None);
	let peering = PeeringManager::new(netapp.clone(), bootstrap_peers, None);

	let peering2 = peering.clone();
	let netapp2 = netapp.clone();
	let fut = tokio::spawn(async move {
		tokio::join!(
			netapp2.listen(listen_addr, None, must_exit.clone()),
			peering2.run(must_exit.clone()),
		);
	});

	(fut, netapp, peering)
}

/// A peer which closes a connection must be noticed at once, not at the next
/// request: until then `try_connect` considers the peer connected, so that a
/// restarted peer is never reconnected to and the first request fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_connection_is_noticed_without_traffic() {
	let netid = auth::gen_key();
	let (pk_server, sk_server) = ed25519::gen_keypair();
	let (_, sk_client) = ed25519::gen_keypair();

	let port = std::net::TcpListener::bind("127.0.0.1:0")
		.unwrap()
		.local_addr()
		.unwrap()
		.port();
	let addr: SocketAddr = SocketAddr::new("127.0.0.1".parse().unwrap(), port);

	let server = NetApp::new(0u64, netid.clone(), sk_server, None);
	let (stop_tx, stop_rx) = watch::channel(false);
	let listener = tokio::spawn(server.listen(addr, None, stop_rx));
	tokio::time::sleep(Duration::from_millis(200)).await;

	let client = NetApp::new(0u64, netid, sk_client, None);
	let (gone_tx, mut gone_rx) = watch::channel(false);
	client.on_disconnected(move |_, _| {
		let _ = gone_tx.send(true);
	});
	client.clone().try_connect(addr, pk_server).await.unwrap();
	// Let the hello exchange finish: afterwards the connection is idle
	tokio::time::sleep(Duration::from_millis(200)).await;

	stop_tx.send(true).unwrap();
	listener.await.unwrap();

	tokio::time::timeout(Duration::from_secs(3), gone_rx.changed())
		.await
		.expect("closed connection still considered open")
		.unwrap();
}

/// Same while a request is waiting for its answer: the request must fail and
/// the connection must be deregistered, so that the peer is reconnected to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_cut_during_a_request_is_deregistered() {
	let netid = auth::gen_key();
	let (pk_server, sk_server) = ed25519::gen_keypair();
	let (_, sk_client) = ed25519::gen_keypair();

	let server = NetApp::new(0u64, netid.clone(), sk_server, None);
	let endpoint = server.endpoint::<Stall, Stuck>("test/stuck".into());
	endpoint.set_handler(Arc::new(Stuck));
	let addr = free_addr();
	let (stop_tx, stop_rx) = watch::channel(false);
	tokio::spawn(server.listen(addr, None, stop_rx));
	tokio::time::sleep(Duration::from_millis(200)).await;

	// A relay in between, to cut the connection as a dead peer would
	let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let relay_addr = relay.local_addr().unwrap();
	let (cut_tx, mut cut_rx) = watch::channel(false);
	tokio::spawn(async move {
		let (mut down, _) = relay.accept().await.unwrap();
		let mut up = tokio::net::TcpStream::connect(addr).await.unwrap();
		select! {
			_ = tokio::io::copy_bidirectional(&mut down, &mut up) => (),
			_ = cut_rx.changed() => (),
		}
	});

	let client = NetApp::new(0u64, netid, sk_client, None);
	let (gone_tx, mut gone_rx) = watch::channel(false);
	client.on_disconnected(move |_, _| {
		let _ = gone_tx.send(true);
	});
	client
		.clone()
		.try_connect(relay_addr, pk_server)
		.await
		.unwrap();
	let caller = client.endpoint::<Stall, Stuck>("test/stuck".into());
	let request = tokio::spawn(async move { caller.call(&pk_server, Stall, PRIO_NORMAL).await });
	tokio::time::sleep(Duration::from_millis(300)).await;
	assert!(!request.is_finished());

	cut_tx.send(true).unwrap();

	let answer = tokio::time::timeout(Duration::from_secs(3), request)
		.await
		.expect("request still waiting on a dead connection")
		.unwrap();
	assert!(answer.is_err());
	tokio::time::timeout(Duration::from_secs(3), gone_rx.changed())
		.await
		.expect("dead connection still registered")
		.unwrap();
	drop(stop_tx);
}

fn free_addr() -> SocketAddr {
	std::net::TcpListener::bind("127.0.0.1:0")
		.unwrap()
		.local_addr()
		.unwrap()
}

/// An endpoint which never answers
struct Stuck;

#[derive(serde::Serialize, serde::Deserialize)]
struct Stall;

impl Message for Stall {
	type Response = ();
}

impl EndpointHandler<Stall> for Stuck {
	async fn handle(self: &Arc<Self>, _: &Stall, _: NodeID) {
		std::future::pending::<()>().await;
	}
}
