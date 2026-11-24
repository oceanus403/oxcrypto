use super::template::{CollisionAware, CollisionOutput, fixed_digest_checked};

fixed_digest_checked! {
    /// SHA-1 digest algorithms with collision detection.
    Sha1Checked, "SHA1_CHECKED", "oxcrypto.hash.sha1_checked" {
        Sha1Checked => sha1_checked::Sha1,
    }
}

impl CollisionAware for sha1_checked::Sha1 {
    fn try_oneshot(data: &[u8]) -> CollisionOutput {
        collision_output(sha1_checked::Sha1::try_digest(data))
    }

    fn try_finish(self) -> CollisionOutput {
        collision_output(self.try_finalize())
    }
}

fn collision_output(result: sha1_checked::CollisionResult) -> CollisionOutput {
    let status = match &result {
        sha1_checked::CollisionResult::Ok(_) => "ok",
        sha1_checked::CollisionResult::Mitigated(_) => "mitigated",
        sha1_checked::CollisionResult::Collision(_) => "collision",
    };
    CollisionOutput {
        digest: result.hash().to_vec(),
        status,
    }
}
