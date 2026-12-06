import Foundation
import MachO

/// Test-only symbol rebinding (fishhook method, Swift port): replaces the lazy and non-lazy symbol pointers of the named
/// functions in every image loaded into the test host, and keeps the original slot values so that `restore()` puts them back.
/// Test target only. Nothing here is linked into the SDK or into a release build.
enum SecurityRebinder {
	private struct Slot {
		let address: UnsafeMutablePointer<UnsafeMutableRawPointer?>
		let original: UnsafeMutableRawPointer?
	}

	private static let lock = NSLock()
	private static var slots: [Slot] = []
	private static var recorded = Set<UInt>()

	/// Replaces every pointer that refers to one of the named symbols. Returns the number of slots changed per symbol name.
	@discardableResult
	static func rebind(_ replacements: [String: UnsafeMutableRawPointer]) -> [String: Int] {
		lock.lock()
		defer { lock.unlock() }
		var counts: [String: Int] = [:]
		for i in 0..<_dyld_image_count() {
			guard let header = _dyld_get_image_header(i) else { continue }
			let slide = _dyld_get_image_vmaddr_slide(i)
			let raw = UnsafeRawPointer(header).assumingMemoryBound(to: mach_header_64.self)
			for (name, n) in rebindImage(raw, slide: slide, replacements) {
				counts[name, default: 0] += n
			}
		}
		return counts
	}

	/// Puts every replaced slot back to the value it had before the first rebinding.
	static func restore() {
		lock.lock()
		defer { lock.unlock() }
		for slot in slots.reversed() {
			makeWritable(UnsafeMutableRawPointer(slot.address))
			slot.address.pointee = slot.original
		}
		slots.removeAll()
		recorded.removeAll()
	}

	static var replacedSlotCount: Int {
		lock.lock()
		defer { lock.unlock() }
		return slots.count
	}

	private static func makeWritable(_ p: UnsafeMutableRawPointer) {
		let page = UInt(bitPattern: p) & ~UInt(vm_page_size - 1)
		_ = vm_protect(mach_task_self_, vm_address_t(page), vm_size_t(vm_page_size), 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)
	}

	private static func rebindImage(_ header: UnsafePointer<mach_header_64>, slide: Int,
	                                _ replacements: [String: UnsafeMutableRawPointer]) -> [String: Int] {
		var cur = UnsafeRawPointer(header).advanced(by: MemoryLayout<mach_header_64>.size)
		var linkedit: UnsafePointer<segment_command_64>?
		var symtab: UnsafePointer<symtab_command>?
		var dysymtab: UnsafePointer<dysymtab_command>?
		var dataSegs: [UnsafePointer<segment_command_64>] = []
		for _ in 0..<header.pointee.ncmds {
			let lc = cur.assumingMemoryBound(to: load_command.self)
			switch lc.pointee.cmd {
			case UInt32(LC_SEGMENT_64):
				let seg = cur.assumingMemoryBound(to: segment_command_64.self)
				let name = withUnsafePointer(to: seg.pointee.segname) { $0.withMemoryRebound(to: CChar.self, capacity: 16) { String(cString: $0) } }
				if name == "__LINKEDIT" { linkedit = seg }
				if name == "__DATA" || name == "__DATA_CONST" { dataSegs.append(seg) }
			case UInt32(LC_SYMTAB): symtab = cur.assumingMemoryBound(to: symtab_command.self)
			case UInt32(LC_DYSYMTAB): dysymtab = cur.assumingMemoryBound(to: dysymtab_command.self)
			default: break
			}
			cur = cur.advanced(by: Int(lc.pointee.cmdsize))
		}
		guard let le = linkedit, let st = symtab, let dst = dysymtab, dst.pointee.nindirectsyms > 0 else { return [:] }
		let base = UInt(bitPattern: slide) &+ UInt(le.pointee.vmaddr) &- UInt(le.pointee.fileoff)
		guard let symbols = UnsafePointer<nlist_64>(bitPattern: base &+ UInt(st.pointee.symoff)),
		      let strtab = UnsafePointer<CChar>(bitPattern: base &+ UInt(st.pointee.stroff)),
		      let indirect = UnsafePointer<UInt32>(bitPattern: base &+ UInt(dst.pointee.indirectsymoff)) else { return [:] }
		var counts: [String: Int] = [:]
		for seg in dataSegs {
			var sp = UnsafeRawPointer(seg).advanced(by: MemoryLayout<segment_command_64>.size)
			for _ in 0..<seg.pointee.nsects {
				let sec = sp.assumingMemoryBound(to: section_64.self)
				let type = sec.pointee.flags & UInt32(SECTION_TYPE)
				if type == UInt32(S_LAZY_SYMBOL_POINTERS) || type == UInt32(S_NON_LAZY_SYMBOL_POINTERS) {
					let count = Int(sec.pointee.size) / MemoryLayout<UnsafeMutableRawPointer>.size
					if let ptrs = UnsafeMutablePointer<UnsafeMutableRawPointer?>(bitPattern: UInt(slide) &+ UInt(sec.pointee.addr)) {
						let first = Int(sec.pointee.reserved1)
						for k in 0..<count {
							let idx = indirect[first + k]
							if idx == UInt32(INDIRECT_SYMBOL_ABS) || idx == UInt32(INDIRECT_SYMBOL_LOCAL)
								|| idx == (UInt32(INDIRECT_SYMBOL_LOCAL) | UInt32(INDIRECT_SYMBOL_ABS)) { continue }
							let strx = Int(symbols[Int(idx)].n_un.n_strx)
							let raw = String(cString: strtab + strx)
							let bare = raw.hasPrefix("_") ? String(raw.dropFirst()) : raw
							guard let replacement = replacements[bare], ptrs[k] != replacement else { continue }
							let slotAddress = ptrs + k
							if !recorded.contains(UInt(bitPattern: slotAddress)) {
								recorded.insert(UInt(bitPattern: slotAddress))
								slots.append(Slot(address: slotAddress, original: ptrs[k]))
							}
							makeWritable(UnsafeMutableRawPointer(slotAddress))
							slotAddress.pointee = replacement
							counts[bare, default: 0] += 1
						}
					}
				}
				sp = sp.advanced(by: MemoryLayout<section_64>.size)
			}
		}
		return counts
	}
}
