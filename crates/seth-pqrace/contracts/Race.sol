// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// A token anyone may draw from: an account that never held any starts with
/// a balance, so a load generator needs no minting round.
contract Token {
    event Transfer(address indexed from, address indexed to, uint256 value);

    mapping(address => uint256) private held;
    mapping(address => bool) private drawn;

    function balanceOf(address owner) public view returns (uint256) {
        return drawn[owner] ? held[owner] : 1e30;
    }

    function transfer(address to, uint256 value) external returns (bool) {
        uint256 from = balanceOf(msg.sender);
        require(from >= value, "balance");
        uint256 into = balanceOf(to);
        (drawn[msg.sender], drawn[to]) = (true, true);
        held[msg.sender] = from - value;
        if (to != msg.sender) {
            held[to] = into + value;
        }
        emit Transfer(msg.sender, to, value);
        return true;
    }
}

/// A central limit order book of one market: price-time priority within a
/// price level, a taker crossing the best opposite levels before resting.
contract Book {
    event Rested(uint256 indexed id, address indexed owner, bool buy, uint64 price, uint64 quantity);
    event Traded(uint256 indexed maker, address indexed taker, uint64 price, uint64 quantity);

    struct Order {
        address owner;
        uint64 quantity;
        uint32 next;
    }

    struct Level {
        uint32 head;
        uint32 tail;
    }

    uint64 public constant LEVELS = 64;
    uint256 private constant MAX_FILLS = 4;

    mapping(uint256 => Order) private orders;
    mapping(bool => mapping(uint64 => Level)) private levels;
    mapping(address => int256) public position;
    uint32 private last;
    uint64 public bestBid;
    uint64 public bestAsk = LEVELS;

    function place(bool buy, uint64 price, uint64 quantity) external returns (uint64 left) {
        require(price > 0 && price < LEVELS && quantity > 0, "order");
        left = quantity;
        uint256 fills;
        while (left > 0 && fills < MAX_FILLS) {
            uint64 best = buy ? bestAsk : bestBid;
            if (buy ? (best >= LEVELS || best > price) : (best == 0 || best < price)) {
                break;
            }
            Level storage level = levels[!buy][best];
            uint32 id = level.head;
            if (id == 0) {
                if (buy) bestAsk = best + 1; else bestBid = best - 1;
                continue;
            }
            Order storage maker = orders[id];
            uint64 traded = maker.quantity < left ? maker.quantity : left;
            maker.quantity -= traded;
            left -= traded;
            position[maker.owner] += buy ? -int256(uint256(traded)) : int256(uint256(traded));
            emit Traded(id, msg.sender, best, traded);
            if (maker.quantity == 0) {
                level.head = maker.next;
                if (maker.next == 0) level.tail = 0;
                delete orders[id];
            }
            fills++;
        }
        uint64 filled = quantity - left;
        if (filled > 0) {
            position[msg.sender] += buy ? int256(uint256(filled)) : -int256(uint256(filled));
        }
        if (left > 0 && fills < MAX_FILLS) {
            uint32 id = ++last;
            orders[id] = Order(msg.sender, left, 0);
            Level storage level = levels[buy][price];
            if (level.tail == 0) level.head = id; else orders[level.tail].next = id;
            level.tail = id;
            if (buy && price > bestBid) bestBid = price;
            if (!buy && price < bestAsk) bestAsk = price;
            emit Rested(id, msg.sender, buy, price, left);
        }
    }
}
