use super::*;

const VMM: u32 = 164_999;
const OP: u32 = 1000;
const KVM_GID: u32 = 78;

fn device(mode: u32, acl: Option<Vec<AclEntry>>) -> Device {
    Device {
        path: PathBuf::from(KVM),
        mode,
        uid: 0,
        gid: KVM_GID,
        acl,
    }
}

fn e(tag: Tag, perm: u16) -> AclEntry {
    AclEntry { tag, perm }
}

/// An access ACL as `setfacl` leaves it: the mode's three classes, the
/// named entries, and a mask (the mode's group bits are then the mask).
fn acl(named: &[AclEntry], mask: u16, other: u16) -> Option<Vec<AclEntry>> {
    let mut v = vec![e(Tag::UserObj, 6), e(Tag::GroupObj, 6)];
    v.extend_from_slice(named);
    v.push(e(Tag::Mask, mask));
    v.push(e(Tag::Other, other));
    Some(v)
}

fn detection(dev: Device, vmm_open: Result<(), Errno>, op_open: Result<(), Errno>) -> Detection {
    Detection {
        device: dev,
        vmm: Ids {
            uid: VMM,
            gids: vec![VMM],
        },
        vmm_open: Ok(vmm_open),
        operator: Ids {
            uid: OP,
            gids: vec![OP, KVM_GID],
        },
        operator_open: op_open,
    }
}

const ACCEPT: Request = Request {
    accept_weaker: true,
    separate_identity_required: false,
};

#[test]
fn an_acl_reads_back_as_it_was_written_and_a_bad_one_is_refused() {
    let entries = acl(&[e(Tag::User(VMM), 6), e(Tag::Group(5), 4)], 6, 0).unwrap_or_default();
    let bytes = encode_acl(&entries);
    assert_eq!(bytes.len(), 4 + 8 * entries.len());
    // Written in the kernel's order: owner, named users, owning group,
    // named groups, mask, others.
    let read = parse_acl(&bytes).unwrap_or_else(|e| panic!("{e}"));
    let tags: Vec<Tag> = read.iter().map(|e| e.tag).collect();
    assert_eq!(
        tags,
        [
            Tag::UserObj,
            Tag::User(VMM),
            Tag::GroupObj,
            Tag::Group(5),
            Tag::Mask,
            Tag::Other
        ]
    );
    let mut sorted = entries;
    sorted.sort_by_key(|e| e.tag.code());
    assert_eq!(read, sorted);
    assert!(parse_acl(&[2, 0, 0]).is_err());
    assert!(parse_acl(&[3, 0, 0, 0]).is_err());
    assert!(parse_acl(&[2, 0, 0, 0, 1]).is_err());
    let mut unknown = encode_acl(&[e(Tag::Other, 6)]);
    unknown[4] = 0x40;
    assert!(parse_acl(&unknown).is_err());
}

#[test]
fn the_mode_alone_decides_without_an_acl() {
    let world = device(0o666, None);
    assert!(world.grants_rw(VMM, &[VMM]).rw);
    let restricted = device(0o660, None);
    let g = restricted.grants_rw(VMM, &[VMM]);
    assert!(!g.rw);
    assert_eq!(g.by, "others ---");
    assert!(restricted.grants_rw(OP, &[OP, KVM_GID]).rw);
    assert!(!restricted.grants_rw(OP, &[OP]).rw);
    // The owner's class decides for the owner, whatever the others have.
    let owner_none = Device {
        uid: VMM,
        ..device(0o066, None)
    };
    assert!(!owner_none.grants_rw(VMM, &[VMM]).rw);
}

/// The mode bits mislead where the device has an ACL; the ACL decides.
#[test]
fn the_acl_decides_where_there_is_one() {
    // The service's arrangement: 0660 root:kvm and an entry for the VMM.
    let service = device(0o660, acl(&[e(Tag::User(VMM), 6)], 6, 0));
    let g = service.grants_rw(VMM, &[VMM]);
    assert!(g.rw, "{g:?}");
    assert!(g.by.contains("user:164999"), "{g:?}");
    // The entry under a read-only mask grants no write.
    let masked = device(0o640, acl(&[e(Tag::User(VMM), 6)], 4, 0));
    assert!(!masked.grants_rw(VMM, &[VMM]).rw);
    // Others may, but the VMM's own entry says no: the named entry wins.
    let denied = device(0o666, acl(&[e(Tag::User(VMM), 0)], 6, 6));
    assert!(!denied.grants_rw(VMM, &[VMM]).rw);
    assert!(denied.grants_rw(VMM + 1, &[VMM + 1]).rw);
    // A named group, and a matched group that grants nothing: the others'
    // bits are then not consulted.
    let group = device(0o660, acl(&[e(Tag::Group(VMM), 6)], 6, 0));
    assert!(group.grants_rw(VMM, &[VMM]).rw);
    let matched = device(0o606, acl(&[e(Tag::Group(VMM), 0)], 0, 6));
    assert!(!matched.grants_rw(VMM, &[VMM]).rw);
}

/// The reference host: the subordinate mode, whatever the request.
#[test]
fn a_world_accessible_device_selects_the_subordinate_vmm() {
    let d = detection(device(0o666, None), Ok(()), Ok(()));
    for req in [Request::default(), ACCEPT] {
        let c = select(&d, req).unwrap_or_else(|r| panic!("{r}"));
        assert_eq!(c.mode, Mode::Subordinate);
        assert!(c.why.contains("others rw-"), "{}", c.why);
    }
    assert_eq!(Mode::Subordinate.label(), SEPARATE_LABEL);
    assert_eq!(Mode::Subordinate.identity(), Identity::Subordinate);
}

/// Ubuntu's arrangement: refused with the cause and every fix, unless the
/// weaker mode is accepted and allowed.
#[test]
fn a_group_restricted_device_refuses_the_subordinate_vmm_and_names_the_fixes() {
    let d = detection(device(0o660, None), Err(Errno::EACCES), Ok(()));
    let refused = select(&d, Request::default()).err();
    let Some(r @ Refusal::SubordinateDenied { .. }) = refused else {
        panic!("{refused:?}");
    };
    let text = r.to_string();
    for want in [
        "0660",
        "(0:78)",
        "164999",
        "others ---",
        "EACCES",
        "mode 0666",
        "installed service",
        ACCEPT_WEAKER,
        WEAKER_LABEL,
    ] {
        assert!(text.contains(want), "{want:?} not in {text}");
    }
    let c = select(&d, ACCEPT).unwrap_or_else(|r| panic!("{r}"));
    assert_eq!(c.mode, Mode::CallerMapped);
    assert_eq!(c.mode.label(), "weaker: operator identity");
    assert_eq!(c.mode.identity(), Identity::CallerMapped);
    let report = serde_json::to_value(KvmReport::of(&c, &d.device)).unwrap_or_default();
    assert_eq!(report["mode"], "caller-mapped");
    assert_eq!(report["label"], "weaker: operator identity");
    // A request that requires a separate identity is refused even so.
    let required = Request {
        separate_identity_required: true,
        ..ACCEPT
    };
    let refused = select(&d, required).err();
    let Some(r @ Refusal::SeparateIdentityRequired { .. }) = refused else {
        panic!("{refused:?}");
    };
    assert!(r.fix().contains("not offered"), "{r}");
    // A caller outside the group cannot have the weaker mode either.
    let mut outside = d;
    outside.operator.gids = vec![OP];
    outside.operator_open = Err(Errno::EACCES);
    let refused = select(&outside, ACCEPT).err();
    assert!(
        matches!(refused, Some(Refusal::NoIdentity { .. })),
        "{refused:?}"
    );
}

/// The permissions and the open must agree; neither alone selects the
/// subordinate mode.
#[test]
fn the_subordinate_vmm_needs_both_the_permissions_and_the_open() {
    // The permissions allow, the open was refused (an LSM, a device
    // cgroup): refused.
    let open_refused = detection(device(0o666, None), Err(Errno::EPERM), Ok(()));
    assert!(matches!(
        select(&open_refused, Request::default()),
        Err(Refusal::SubordinateDenied { .. })
    ));
    // The open succeeded, the permissions read here do not allow it.
    let disagree = detection(device(0o660, None), Ok(()), Ok(()));
    assert!(select(&disagree, Request::default()).is_err());
    // The open could not be tried.
    let mut untried = detection(device(0o666, None), Ok(()), Ok(()));
    untried.vmm_open = Err("no newuidmap".into());
    let refused = select(&untried, Request::default()).err();
    assert!(
        refused
            .as_ref()
            .is_some_and(|r| r.cause().contains("could not be tried: no newuidmap")),
        "{refused:?}"
    );
}

#[test]
fn a_device_the_vmm_cannot_open_at_boot_is_a_typed_refusal() {
    let e = JailError::Device {
        path: PathBuf::from("/dev/kvm"),
        errno: Errno::EACCES,
    };
    let r = at_boot(Mode::Subordinate, e).unwrap_or_else(|why| panic!("{why}"));
    assert_eq!(
        r,
        Refusal::AtBoot {
            mode: Mode::Subordinate,
            path: PathBuf::from("/dev/kvm"),
            errno: Errno::EACCES
        }
    );
    assert!(
        r.cause()
            .contains("subordinate VMM could not open /dev/kvm"),
        "{r}"
    );
    assert!(r.cause().contains("EACCES"), "{r}");
    assert_eq!(
        at_boot(
            Mode::CallerMapped,
            JailError::Jail("pivot_root: EPERM".into())
        ),
        Err("pivot_root: EPERM".into())
    );
}

#[test]
fn the_device_is_read_with_its_acl_or_refused() {
    if Path::new(KVM).exists() {
        let d = read_device(Path::new(KVM)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.mode & !0o7777, 0);
        assert!(d.describe().starts_with("/dev/kvm "), "{}", d.describe());
    }
    let not_kvm = read_device(Path::new("/dev/null")).err();
    assert!(
        not_kvm
            .as_ref()
            .is_some_and(|e| e.contains("not the KVM device")),
        "{not_kvm:?}"
    );
    assert!(read_device(Path::new("/nonexistent-playpen-kvm")).is_err());
}

#[test]
fn the_probes_line_reads_back() {
    let line = |step| {
        let (r, w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
        write_step(&w, step);
        drop(w);
        read_step(&read_all(&r))
    };
    assert_eq!(line(("open", 0)), Ok(Ok(())));
    assert_eq!(line(("open", 13)), Ok(Err(Errno::EACCES)));
    let failed = line(("setgroups", 1));
    assert!(
        failed
            .as_ref()
            .is_err_and(|e| e.contains("setgroups: EPERM")),
        "{failed:?}"
    );
    assert!(line(("mapped", 0)).is_err());
    assert!(read_step("").is_err());
}
