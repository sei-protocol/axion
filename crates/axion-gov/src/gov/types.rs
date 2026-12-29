//! gov's ABI types. Strings are declared `bytes`, which encode the same way,
//! so names and text keep their bytes as sei-chain's decoder does.

alloy_sol_types::sol! {
    struct TextContent {
        bytes title;
        bytes description;
        bool isExpedited;
    }

    struct UpgradePlan {
        bytes name;
        uint64 height;
        bytes info;
    }

    struct SoftwareUpgradeContent {
        bytes title;
        bytes description;
        UpgradePlan plan;
        bool isExpedited;
    }

    struct CancelSoftwareUpgradeContent {
        bytes title;
        bytes description;
        bytes name;
        bool isExpedited;
    }

    struct ParamChange {
        bytes subspace;
        bytes key;
        bytes value;
    }

    struct ParamChangeContent {
        bytes title;
        bytes description;
        ParamChange[] changes;
        bool isExpedited;
    }

    struct ProtocolUpgradeContent {
        bytes title;
        bytes description;
        uint64 version;
        uint64 earliestEpoch;
        uint64 expiryEpoch;
        uint64 minReadinessBps;
        bool isExpedited;
    }

    struct CancelProtocolUpgradeContent {
        bytes title;
        bytes description;
        uint64 planId;
        bool isExpedited;
    }

    struct WeightedVoteOption {
        int32 option;
        uint256 weight;
    }

    struct TallyResultData {
        uint256 yes;
        uint256 abstain;
        uint256 no;
        uint256 noWithVeto;
    }

    struct ProposalData {
        uint64 id;
        int32 status;
        TallyResultData finalTallyResult;
        uint64 submitTime;
        uint64 depositEndTime;
        uint256 totalDeposit;
        uint64 votingStartTime;
        uint64 votingEndTime;
        bool isExpedited;
        uint8 contentType;
        bytes content;
    }

    struct VoteData {
        uint64 proposalId;
        address voter;
        WeightedVoteOption[] options;
    }

    struct DepositData {
        uint64 proposalId;
        address depositor;
        uint256 amount;
    }

    struct GovParams {
        uint64 votingPeriod;
        uint64 expeditedVotingPeriod;
        uint256 minDeposit;
        uint64 maxDepositPeriod;
        uint256 minExpeditedDeposit;
        uint256 quorum;
        uint256 threshold;
        uint256 vetoThreshold;
        uint256 expeditedQuorum;
        uint256 expeditedThreshold;
    }
}
