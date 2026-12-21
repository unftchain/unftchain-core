#ifndef UNFTCOIN_NFT_RPC_H
#define UNFTCOIN_NFT_RPC_H

#include <rpc/server.h>
#include <rpc/util.h>
#include <univalue.h>

RPCHelpMan createnft();
RPCHelpMan getnfthistory();
RPCHelpMan getnftstate();
RPCHelpMan transfernft();
RPCHelpMan getwalletnft();
RPCHelpMan listwalletnfts();
RPCHelpMan getnftstatev2();
RPCHelpMan createnftv2();
RPCHelpMan transfernftv2();
RPCHelpMan salenftv2();
Span<const CRPCCommand> GetWalletNFTCommands();

#endif // UNFTCOIN_NFT_RPC_H
