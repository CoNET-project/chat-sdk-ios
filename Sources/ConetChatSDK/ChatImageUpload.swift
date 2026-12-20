import Foundation
import CoreFoundation
// One instance per verified document and account generation; all mutations on serial background queue.
final class ChatImageUpload {
 static let name = "chatImageUpload"
 static let capability = "chat.imageUpload.v1"
 private static let chunkSize = 32768
 private static let maxTotal = 240 * 1024 * 1024
 private static let maxSafeInt = 9007199254740991
 private static let maxRecent = 32
 private static let commonKeys: Set<String> = ["type", "op", "uploadId", "owner", "peer", "total", "digest", "reqId"]
 /// The wire of one command: the image command, or the file command (chatFileUpload), which adds the `kind` field.
 struct Wire {
  let name: String
  let kindRequired: Bool
  /// The `kind` values this wire accepts. The image wire takes none, since it has no kind field.
  let kinds: Set<String>
  static let image = Wire(name: ChatImageUpload.name, kindRequired: false, kinds: [])
  /// The pdf and video lane of the file command.
  static let file = Wire(name: ChatFileUpload.name, kindRequired: true, kinds: ChatFileUpload.kinds.subtracting([ChatFileUpload.voiceKind]))
  /// The voice lane of the file command: the same wire, accepting only kind "voice".
  static let voiceFile = Wire(name: ChatFileUpload.name, kindRequired: true, kinds: ChatFileUpload.kinds.intersection([ChatFileUpload.voiceKind]))
  var common: Set<String> { kindRequired ? ChatImageUpload.commonKeys.union(["kind"]) : ChatImageUpload.commonKeys }
  var chunk: Set<String> { common.union(["offset", "data"]) }
  var ticketKeys: [String] { kindRequired ? ["owner", "peer", "digest", "uploadId", "kind"] : ["owner", "peer", "digest", "uploadId"] }
 }
 let wire: Wire
 init(wire: Wire = .image) { self.wire = wire }
 private static let dataUrlHead: [UInt8] = Array("data:application/octet-stream;base64,".utf8)

 private struct Meta { let uploadId: String; let owner: String; let peer: String; let total: Int; let digest: String; let kind: String? }
 private var meta: Meta?
 private var bytes: ImageSpool?
 private var recentIds: [String] = []
 private func activeMeta(_ id: String, _ owner: String, _ peer: String, _ total: Int, _ digest: String, _ kind: String?) throws -> Meta {
  guard let m = meta, m.uploadId == id, m.owner == owner, m.peer == peer, m.total == total, m.digest == digest, m.kind == kind else { throw Failure.invalid }
  return m
 }
 private static func integer(_ value: Any?, _ range: ClosedRange<Int>) -> Int? {
  guard let value = value else { return nil }
  let object = value as AnyObject
  if CFGetTypeID(object) == CFBooleanGetTypeID() { return nil }
  guard let number = object as? NSNumber else { return nil }
  guard number.doubleValue == Double(number.int64Value) else {return nil}
  let raw = number.int64Value
  guard raw >= Int64(range.lowerBound), raw <= Int64(range.upperBound) else { return nil }
  return Int(raw)
 }
 private static func isLowerHex(_ text: String, count: Int) -> Bool {
  let units = text.utf8
  return units.count == count && units.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
 }
 private static func isAddress(_ text: String) -> Bool {
  text.hasPrefix("0x") && isLowerHex(String(text.dropFirst(2)), count: 40)
 }
 private static func isDigest(_ text: String) -> Bool {
  text.hasPrefix("0x") && isLowerHex(String(text.dropFirst(2)), count: 64)
 }
 static func isCancel(_ body:[String:Any], wire: Wire = .image)->Bool {
  Set(body.keys)==wire.common && (body["type"] as? String)==wire.name && (body["op"] as? String)=="cancel"
  && integer(body["reqId"],1...maxSafeInt) != nil && integer(body["total"],1...maxTotal) != nil
 }
 private var tail=Data()
 private func acceptSlice(_ bytes:Data, first:Bool, last:Bool)->Bool {
  if first {tail=Data();guard bytes.starts(with:Self.dataUrlHead) else {return false}}
  var block=tail
  block.append(contentsOf:bytes.dropFirst(first ? Self.dataUrlHead.count : 0))
  let remainder=block.count % 4
  if last && remainder != 0 {return false}
  tail=Data(block.suffix(remainder))
  block.removeLast(remainder)
  if block.isEmpty || (!last && block.contains(61)) {return false}
  guard let raw=Data(base64Encoded:block) else {return false}
  return raw.base64EncodedData()==block
 }
 func handle(_ body:[String:Any], owner:String, current:()->Bool, upload:(ImageSpool,String)throws->String) throws -> [String:Any] {
  guard current() else { throw Failure.stale }
  guard let op = body["op"] as? String, ["begin", "chunk", "finish", "cancel"].contains(op) else { throw Failure.invalid }
  guard Set(body.keys) == (op == "chunk" ? wire.chunk : wire.common), (body["type"] as? String) == wire.name else { throw Failure.invalid }
  var kind: String? = nil
  if wire.kindRequired {
   guard let k = body["kind"] as? String, wire.kinds.contains(k) else { throw Failure.invalid }
   kind = k
  }
  guard Self.integer(body["reqId"], 1...Self.maxSafeInt) != nil,
        let uploadId = body["uploadId"] as? String, Self.isLowerHex(uploadId, count: 32),
        let bodyOwner = body["owner"] as? String, bodyOwner == owner.lowercased(), Self.isAddress(bodyOwner),
        let peer = body["peer"] as? String, Self.isAddress(peer),
        let total = Self.integer(body["total"], 1...Self.maxTotal),
        let digestHex = body["digest"] as? String, Self.isDigest(digestHex)
  else { throw Failure.invalid }
  switch op {
  case "begin":
   guard meta == nil, !recentIds.contains(uploadId) else { throw Failure.invalid }
   let newFile = try ImageSpool()
   meta = Meta(uploadId: uploadId, owner: bodyOwner, peer: peer, total: total, digest: digestHex, kind: kind)
   bytes = newFile
   recentIds.append(uploadId)
   if recentIds.count > Self.maxRecent { recentIds.removeFirst() }
   return ["received": 0]
  case "chunk":
   let m = try activeMeta(uploadId, bodyOwner, peer, total, digestHex, kind)
   guard let file = bytes else {throw Failure.invalid}
   guard let offset = Self.integer(body["offset"], 0...Self.maxTotal), offset == file.count,
         let encoded = body["data"] as? String else { throw Failure.invalid }
   let expected = min(Self.chunkSize, m.total - file.count)
   guard expected > 0, encoded.utf8.count == 4 * ((expected + 2) / 3),
         let chunk = Data(base64Encoded: encoded), chunk.count == expected,
         chunk.base64EncodedString() == encoded else { throw Failure.invalid }
   guard acceptSlice(chunk,first:offset == 0,last:offset + expected == m.total) else { throw Failure.invalid }
   try file.append(chunk)
   return ["received": file.count]
  case "finish":
   let m = try activeMeta(uploadId, bodyOwner, peer, total, digestHex, kind)
   guard let file = bytes else {throw Failure.invalid}
   guard file.count == m.total else { throw Failure.invalid }
   let payload = file
   bytes = nil
   meta = nil
   guard try payload.hexDigest(current) == m.digest else { throw Failure.failed }
   guard current() else { throw Failure.stale }
   let fragmentHash = try upload(payload, m.digest)
   guard current() else { throw Failure.stale }
   guard fragmentHash == m.digest else { throw Failure.failed }
   return ["received": m.total, "fragmentHash": fragmentHash]
  case "cancel":
   _ = try activeMeta(uploadId, bodyOwner, peer, total, digestHex, kind)
   meta = nil
   bytes = nil
   return ["received": 0]
  default:
   throw Failure.invalid
  }
 }
 enum Failure:Error {case invalid, stale, failed}
}

// Keep only ciphertext in an unlinked temporary file, one network slice in memory.
// The permutation is the existing history Keccak-256, with streaming absorption.
final class ImageSpool {
 private let file:FileHandle
 private(set) var count = 0
 init() throws {
  let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  guard FileManager.default.createFile(atPath:url.path, contents:nil, attributes:[.posixPermissions:0o600]) else {throw ChatImageUpload.Failure.failed}
  defer {try? FileManager.default.removeItem(at:url)}
  file = try FileHandle(forUpdating:url)
  try FileManager.default.removeItem(at:url)
 }
 deinit {try? file.close()}
 func append(_ data:Data) throws { try file.write(contentsOf:data); count += data.count }
 func read(_ offset:Int, _ n:Int)throws->Data {
  try file.seek(toOffset:UInt64(offset))
  guard let d=try file.read(upToCount:n), d.count==n else {throw ChatImageUpload.Failure.failed}
  return d
 }
private static let roundConstants: [UInt64] = [
		0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
		0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
		0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
		0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
		0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
		0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
	]
	/// Rotation offsets indexed by lane `x + 5 * y`.
	private static let rotations: [UInt64] = [
		0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
	]

	@inline(__always)
	private static func rotl(_ x: UInt64, _ n: UInt64) -> UInt64 {
		n == 0 ? x : (x << n) | (x >> (64 - n))
	}

	private static func permute(_ a: inout [UInt64]) {
		var b = [UInt64](repeating: 0, count: 25)
		var c = [UInt64](repeating: 0, count: 5)
		for round in 0..<24 {
			for x in 0..<5 { c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] }
			for x in 0..<5 {
				let d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1)
				for y in 0..<5 { a[x + 5 * y] ^= d }
			}
			for x in 0..<5 {
				for y in 0..<5 {
					let i = x + 5 * y
					b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(a[i], rotations[i])
				}
			}
			for y in 0..<5 {
				for x in 0..<5 {
					a[x + 5 * y] = b[x + 5 * y] ^ (~b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y])
				}
			}
			a[0] ^= roundConstants[round]
		}
	}

	
 func hexDigest(_ current:()->Bool)throws->String {
  var a=[UInt64](repeating:0,count:25), pos=0
  repeat {
   guard current() else {throw ChatImageUpload.Failure.stale}
   let n=min(count-pos,136*512)
   var block=[UInt8](try read(pos,n))
   pos+=n
   if pos == count {
    block.append(1)
    while block.count%136 != 0 {block.append(0)}
    block[block.count-1] |= 128
   }
   for off in stride(from:0,to:block.count,by:136) {
    for j in 0..<136 { a[j/8] ^= UInt64(block[off+j]) << UInt64(j%8*8) }
    Self.permute(&a)
   }
  } while pos<count
  var result="0x"
  for j in 0..<32 { result += String(format:"%02x",UInt8(truncatingIfNeeded:a[j/8] >> UInt64(j%8*8))) }
  return result
 }
}

// Job ownership stays live through finish. Cancellation bypasses the serial worker.
final class ImageTicket {
 let owner:String
 let meta:[String:String]
 let total:Int
 let arity:Int
 let valid:()->Bool
 let expires = ProcessInfo.processInfo.systemUptime + 300
 private let lock=NSLock()
 private var stopped=false
 private var active:URLSessionTask?
 init(_ body:[String:Any],_ owner:String,_ valid:@escaping ()->Bool,keys:[String]=["owner","peer","digest","uploadId"]) {
  self.owner=owner; self.valid=valid; arity=keys.count
  meta=body.compactMapValues{$0 as? String}.filter{keys.contains($0.key)}
  total=body["total"] as? Int ?? 0
 }
 func matches(_ b:[String:Any])->Bool {
  meta.count==arity && meta.allSatisfy{ b[$0.key] as? String == $0.value } && total == b["total"] as? Int
 }
 func current()->Bool {
  guard ProcessInfo.processInfo.systemUptime < expires, valid() else {return false}
  lock.lock();defer{lock.unlock()};return !stopped
 }
 func start(_ task:URLSessionTask)throws {
  guard current() else {throw ChatImageUpload.Failure.stale}
  lock.lock(); defer{lock.unlock()}
  guard !stopped else {throw ChatImageUpload.Failure.stale}
  active=task;task.resume()
 }
 func abort() {
  lock.lock(); stopped=true; let task=active;active=nil;lock.unlock()
  task?.cancel()
 }
}

final class ImageWire: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
 typealias Err=ChatImageUpload.Failure
 typealias Exchange=(URLRequest)throws->[String:Any]
 private let ticket:ImageTicket
 init(_ t:ImageTicket){ticket=t}
 func urlSession(_ session:URLSession, task:URLSessionTask, willPerformHTTPRedirection response:HTTPURLResponse,
                 newRequest request:URLRequest, completionHandler:@escaping (URLRequest?)->Void){completionHandler(nil)}
 private final class Box: @unchecked Sendable {var value:[String:Any]?}
 private func request(_ req:URLRequest)throws->[String:Any] {
  let done=DispatchSemaphore(value:0), box=Box()
  let config=URLSessionConfiguration.ephemeral
  config.httpShouldSetCookies=false;config.urlCredentialStorage=nil;config.urlCache=nil
  let session=URLSession(configuration:config,delegate:self,delegateQueue:nil)
  defer{session.invalidateAndCancel()}
  let task=session.dataTask(with:req){data,response,error in
   defer{done.signal()}
   guard error == nil, let http=response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
         http.url == req.url, let data, data.count<=16384 else{return}
   box.value=(try? JSONSerialization.jsonObject(with:data)) as? [String:Any]
  }
  try ticket.start(task)
  guard done.wait(timeout:.now()+45) == .success, let value=box.value else {throw Err.failed}
  return value
 }
 func upload(_ file:ImageSpool,_ hash:String,signSelf:()throws->String,exchange:Exchange?=nil)throws->String {
  guard ticket.current() else {throw Err.stale}
  let auth=try signSelf()
  guard !auth.isEmpty, ticket.current() else {throw Err.stale}
  let fields=[("wallet",ticket.owner),("signMessage",auth),("hash",hash)]
  let base="https://ipfs.conet.network/api/storageFragmentChunk"
  func call(_ req:URLRequest)throws->[String:Any] {
   guard ticket.current() else {throw Err.stale}
   let r=try (exchange ?? request)(req)
   guard ticket.current(), let ok=r["ok"] as? NSNumber, CFGetTypeID(ok)==CFBooleanGetTypeID(),ok.boolValue,
         r["hash"] == nil || r["hash"] as? String == hash else {throw Err.failed}
   return r
  }
  func progress(_ r:[String:Any],_ key:String)throws->Int {
   guard let n=r[key] as? NSNumber,CFGetTypeID(n) != CFBooleanGetTypeID(),n.doubleValue == Double(n.intValue),
         (0...file.count).contains(n.intValue) else {throw Err.failed}
   return n.intValue
  }
  func status()throws->(Int,Bool) {
   var c=URLComponents(string:base+"Status")!
   c.queryItems=fields.map{URLQueryItem(name:$0.0,value:$0.1)}
   let r=try call(URLRequest(url:c.url!,timeoutInterval:40))
   guard let flag=r["complete"] as? NSNumber, CFGetTypeID(flag)==CFBooleanGetTypeID() else {throw Err.failed}
   let n=try progress(r,"received")
   if let total=r["totalSize"], !(total is NSNull) {
    guard try progress(r,"totalSize")==file.count else {throw Err.failed}
   } else if n != 0 { throw Err.failed }
   guard flag.boolValue == (n==file.count) else {throw Err.failed}
   return (n,flag.boolValue)
  }
  var (offset,done)=try status()
  if done {return hash}
  while offset<file.count {
   guard ticket.current() else {throw Err.stale}
   let end=min(file.count,offset+524288), boundary=UUID().uuidString
   var payload=Data()
   func put(_ s:String){payload.append(contentsOf:s.utf8)}
   for (key,value) in fields+[("totalSize",String(file.count)),("offset",String(offset))] {
    put("--\(boundary)\r\nContent-Disposition: form-data; name=\"\(key)\"\r\n\r\n\(value)\r\n")
   }
   put("--\(boundary)\r\nContent-Disposition: form-data; name=\"chunk\"; filename=\"file-fragment.chunk\"\r\nContent-Type: application/octet-stream\r\n\r\n")
   payload.append(try file.read(offset,end-offset));put("\r\n--\(boundary)--\r\n")
   var r=URLRequest(url:URL(string:base)!,timeoutInterval:40)
   r.httpMethod="POST";r.setValue("multipart/form-data; boundary="+boundary,forHTTPHeaderField:"Content-Type");r.httpBody=payload
   let reply=try call(r)
   guard try progress(reply,"received")==end, let done=reply["complete"] as? NSNumber, CFGetTypeID(done)==CFBooleanGetTypeID(), done.boolValue==(end==file.count) else {throw Err.failed}
   if reply["totalSize"] != nil {guard try progress(reply,"totalSize")==file.count else {throw Err.failed}}
   if done.boolValue {guard ticket.current() else {throw Err.failed}; return hash}
   offset=end
  }
  throw Err.failed
 }
}

// The host owns one instance for the lifetime of a single trusted main document.
public final class ChatImageDocument {
 private let lock=NSLock()
 private let queue=DispatchQueue(label:"ChatImageDocument")
 private var live=true
 private var ticket:ImageTicket?
 private var used=Set<Int>()
 private let wire:ChatImageUpload.Wire
 private var transfer:ChatImageUpload
 public init(){ wire=ChatImageUpload.Wire.image; transfer=ChatImageUpload(wire:wire) }
 init(wire:ChatImageUpload.Wire){ self.wire=wire; transfer=ChatImageUpload(wire:wire) }
 public func invalidate() {
  lock.lock();live=false;let old=ticket;ticket=nil;lock.unlock()
  old?.abort()
  queue.async {self.transfer=ChatImageUpload(wire: self.wire)}
 }
 func process(_ body:[String:Any],account:String,current:@escaping ()->Bool,
              sign:@escaping ()throws->String,reply:@escaping ([String:Any]?) ->Void) {
  guard let op=body["op"] as? String, let rid=body["reqId"] as? Int else {reply(nil);return}
  lock.lock()
  guard live, used.count<65536, used.insert(rid).inserted else {lock.unlock();reply(nil);return}
  // A new begin can only replace a stale owner. Never serialize revoke behind network I/O.
  if let old=ticket,!old.current(){old.abort();ticket=nil;queue.async{self.transfer=ChatImageUpload(wire: self.wire)}}
  if op=="begin" && ticket==nil {
   ticket=ImageTicket(body,account,current,keys:wire.ticketKeys)
  } else if op=="begin" {lock.unlock();reply(nil);return}
  guard let job=ticket, job.matches(body), job.owner==account else {
   if op=="begin"{ticket=nil}
   lock.unlock();reply(nil);return
  }
  if op=="cancel" {
   guard ChatImageUpload.isCancel(body,wire:wire) else {lock.unlock();reply(nil);return}
   ticket=nil;job.abort()
   queue.async {self.transfer=ChatImageUpload(wire: self.wire)}
   lock.unlock();reply(["received":0]);return
  }
  queue.async {
   let result=try? self.transfer.handle(body,owner:account,current:{job.current() && current()}) { spool,hash in
    try ImageWire(job).upload(spool,hash,signSelf:sign)
   }
   self.lock.lock()
   let valid=self.live && self.ticket===job && job.current()
   if self.ticket===job && (result==nil || op=="finish") {
    self.ticket=nil
    if result == nil { self.transfer=ChatImageUpload(wire: self.wire) }
   }
   self.lock.unlock()
   if valid && current() {reply(result)}
  }
  lock.unlock()
 }
}
