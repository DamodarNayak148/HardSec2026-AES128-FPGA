#!/usr/bin/env python3
"""
test_aes128.py - exhaustive test suite for the aes128.py golden reference model

Standard library only. Every case prints one line: [PASS]/[FAIL] | category | name | detail
(for cipher vectors the detail shows K=key P=plaintext C=ciphertext, all in hex).

Coverage
--------
  FIPS 197              Appendix B + C.1, full round-by-round trace of Appendix B
  Corner vectors        all-0 / all-1 / 0x55-0xAA / incrementing / single-bit LSB & MSB
  NIST AESAVS KATs      GFSbox (7), KeySbox (21), VarTxt (all 128), VarKey (all 128)
  Bulk sweeps           walking-1 / walking-0 over plaintext and key, all 256 byte-fills,
                        1000 pseudo-random vectors, 1000x chained encryption (SHA-256 / final value)
  GF(2^8)               xtime, gf_mul, inverse - exhaustive over all 256 (x 256) values
  S-box                 bijection, no fixed points, known rows, inverse round-trip
  Key expansion         FIPS A.1, RotWord/SubWord/Rcon, zero & all-ones keys, schedule recurrence
  Round functions       SubBytes, ShiftRows, MixColumns (known columns + inverse), AddRoundKey
  State conversion      column-major layout, round-trips
  Input validation      wrong lengths, wrong types, bytes-like inputs, no input mutation
  Properties            determinism, key/plaintext sensitivity, avalanche, distinct outputs
  Trace                 63 steps, labels, no MixColumns in round 10, silent when trace=False
  CLI                   valid runs, uppercase / 0x-prefixed hex, bad length, non-hex, missing arg

The expected values for the vectors and digests were produced and cross-checked with an
independent AES implementation (OpenSSL) when this suite was written; the NIST AESAVS
values match the published KAT files.

Usage:
    python test_aes128.py          # every case printed
    python test_aes128.py -q       # only failures + summary
"""

import argparse
import contextlib
import hashlib
import io
import os
import subprocess
import sys
from collections import OrderedDict

import aes128 as A

HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(HERE, "aes128.py")

# ===========================================================================
# Reference data (generated once with an independent AES implementation)
# ===========================================================================
DATA = {'corner': {'zero/zero': '66e94bd4ef8a2c3b884cfa59ca342b2e',
            'zero/ones': '3f5b8cc9ea855a0afa7347d23e8d664e',
            'ones/zero': 'a1f6258c877d5fcd8964484538bfc92c',
            'ones/ones': 'bcbf217cb280cf30b2517052193ab979',
            '55/aa': '4e194ac3fb1da6291f5ebab5743e96d4',
            'aa/55': '5a7efe3965060f8f531935f9efb7bfc5',
            'inc/dec': '20a9f992b44c5be8041ffcdc6cae996a',
            'lsb-pt': '58e2fccefa7e3061367f1d57a4e7455a',
            'lsb-key': '0545aad56da2a97c3663d1432a3d1c84',
            'msb-pt': '3ad78e726c1ec02b7ebfe92b23d9ec34',
            'msb-key': '0edd33d3c621e546455bd8ba1418bec8'},
 'gfs': {'f34481ec3cc627bacd5dc3fb08f273e6': '0336763e966d92595a567cc9ce537f5e',
         '9798c4640bad75c7c3227db910174e72': 'a9a1631bf4996954ebc093957b234589',
         '96ab5c2ff612d9dfaae8c31f30c42168': 'ff4f8391a6a40ca5b25d23bedd44a597',
         '6a118a874519e64e9963798a503f1d35': 'dc43be40be0e53712f7e2bf5ca707209',
         'cb9fceec81286ca3e989bd979b0cb284': '92beedab1895a94faa69b632e5cc47ce',
         'b26aeb1874e47ca8358ff22378f09144': '459264f4798f6a78bacb89c15ed3d601',
         '58c8e00b2631686d54eab84b91f0aca1': '08a4e2efec8a8e3312ca7460b9040bbf'},
 'ks': {'10a58869d74be5a374cf867cfb473859': '6d251e6944b051e04eaa6fb4dbf78465',
        'caea65cdbb75e9169ecd22ebe6e54675': '6e29201190152df4ee058139def610bb',
        'a2e2fa9baf7d20822ca9f0542f764a41': 'c3b44b95d9d2f25670eee9a0de099fa3',
        'b6364ac4e1de1e285eaf144a2415f7a0': '5d9b05578fc944b3cf1ccf0e746cd581',
        '64cf9c7abc50b888af65f49d521944b2': 'f7efc89d5dba578104016ce5ad659c05',
        '47d6742eefcc0465dc96355e851b64d9': '0306194f666d183624aa230a8b264ae7',
        '3eb39790678c56bee34bbcdeccf6cdb5': '858075d536d79ccee571f7d7204b1f67',
        '64110a924f0743d500ccadae72c13427': '35870c6a57e9e92314bcb8087cde72ce',
        '18d8126516f8a12ab1a36d9f04d68e51': '6c68e9be5ec41e22c825b7c7affb4363',
        'f530357968578480b398a3c251cd1093': 'f5df39990fc688f1b07224cc03e86cea',
        'da84367f325d42d601b4326964802e8e': 'bba071bcb470f8f6586e5d3add18bc66',
        'e37b1c6aa2846f6fdb413f238b089f23': '43c9f7e62f5d288bb27aa40ef8fe1ea8',
        '6c002b682483e0cabcc731c253be5674': '3580d19cff44f1014a7c966a69059de5',
        '143ae8ed6555aba96110ab58893a8ae1': '806da864dd29d48deafbe764f8202aef',
        'b69418a85332240dc82492353956ae0c': 'a303d940ded8f0baff6f75414cac5243',
        '71b5c08a1993e1362e4d0ce9b22b78d5': 'c2dabd117f8a3ecabfbb11d12194d9d0',
        'e234cdca2606b81f29408d5f6da21206': 'fff60a4740086b3b9c56195b98d91a7b',
        '13237c49074a3da078dc1d828bb78c6f': '8146a08e2357f0caa30ca8c94d1a0544',
        '3071a2a48fe6cbd04f1a129098e308f8': '4b98e06d356deb07ebb824e5713f7be3',
        '90f42ec0f68385f2ffc5dfc03a654dce': '7a20a53d460fc9ce0423a7a0764c6cf2',
        'febd9a24d8b65c1c787d50a4ed3619a9': 'f4a70d8af877f9b02b4c40df57d45b17'},
 'vartxt': ['3ad78e726c1ec02b7ebfe92b23d9ec34',
            'aae5939c8efdf2f04e60b9fe7117b2c2',
            'f031d4d74f5dcbf39daaf8ca3af6e527',
            '96d9fd5cc4f07441727df0f33e401a36',
            '30ccdb044646d7e1f3ccea3dca08b8c0',
            '16ae4ce5042a67ee8e177b7c587ecc82',
            'b6da0bb11a23855d9c5cb1b4c6412e0a',
            'db4f1aa530967d6732ce4715eb0ee24b',
            'a81738252621dd180a34f3455b4baa2f',
            '77e2b508db7fd89234caf7939ee5621a',
            'b8499c251f8442ee13f0933b688fcd19',
            '965135f8a81f25c9d630b17502f68e53',
            '8b87145a01ad1c6cede995ea3670454f',
            '8eae3b10a0c8ca6d1d3b0fa61e56b0b2',
            '64b4d629810fda6bafdf08f3b0d8d2c5',
            'd7e5dbd3324595f8fdc7d7c571da6c2a',
            'f3f72375264e167fca9de2c1527d9606',
            '8ee79dd4f401ff9b7ea945d86666c13b',
            'dd35cea2799940b40db3f819cb94c08b',
            '6941cb6b3e08c2b7afa581ebdd607b87',
            '2c20f439f6bb097b29b8bd6d99aad799',
            '625d01f058e565f77ae86378bd2c49b3',
            'c0b5fd98190ef45fbb4301438d095950',
            '13001ff5d99806efd25da34f56be854b',
            '3b594c60f5c8277a5113677f94208d82',
            'e9c0fc1818e4aa46bd2e39d638f89e05',
            'f8023ee9c3fdc45a019b4e985c7e1a54',
            '35f40182ab4662f3023baec1ee796b57',
            '3aebbad7303649b4194a6945c6cc3694',
            'a2124bea53ec2834279bed7f7eb0f938',
            'b9fb4399fa4facc7309e14ec98360b0a',
            'c26277437420c5d634f715aea81a9132',
            '171a0e1b2dd424f0e089af2c4c10f32f',
            '7cadbe402d1b208fe735edce00aee7ce',
            '43b02ff929a1485af6f5c6d6558baa0f',
            '092faacc9bf43508bf8fa8613ca75dea',
            'cb2bf8280f3f9742c7ed513fe802629c',
            '215a41ee442fa992a6e323986ded3f68',
            'f21e99cf4f0f77cea836e11a2fe75fb1',
            '95e3a0ca9079e646331df8b4e70d2cd6',
            '4afe7f120ce7613f74fc12a01a828073',
            '827f000e75e2c8b9d479beed913fe678',
            '35830c8e7aaefe2d30310ef381cbf691',
            '191aa0f2c8570144f38657ea4085ebe5',
            '85062c2c909f15d9269b6c18ce99c4f0',
            '678034dc9e41b5a560ed239eeab1bc78',
            'c2f93a4ce5ab6d5d56f1b93cf19911c1',
            '1c3112bcb0c1dcc749d799743691bf82',
            '00c55bd75c7f9c881989d3ec1911c0d4',
            'ea2e6b5ef182b7dff3629abd6a12045f',
            '22322327e01780b17397f24087f8cc6f',
            'c9cacb5cd11692c373b2411768149ee7',
            'a18e3dbbca577860dab6b80da3139256',
            '79b61c37bf328ecca8d743265a3d425c',
            'd2d99c6bcc1f06fda8e27e8ae3f1ccc7',
            '1bfd4b91c701fd6b61b7f997829d663b',
            '11005d52f25f16bdc9545a876a63490a',
            '3a4d354f02bb5a5e47d39666867f246a',
            'd451b8d6e1e1a0ebb155fbbf6e7b7dc3',
            '6898d4f42fa7ba6a10ac05e87b9f2080',
            'b611295e739ca7d9b50f8e4c0e754a3f',
            '7d33fc7d8abe3ca1936759f8f5deaf20',
            '3b5e0f566dc96c298f0c12637539b25c',
            'f807c3e7985fe0f5a50e2cdb25c5109e',
            '41f992a856fb278b389a62f5d274d7e9',
            '10d3ed7a6fe15ab4d91acbc7d0767ab1',
            '21feecd45b2e675973ac33bf0c5424fc',
            '1480cb3955ba62d09eea668f7c708817',
            '66404033d6b72b609354d5496e7eb511',
            '1c317a220a7d700da2b1e075b00266e1',
            'ab3b89542233f1271bf8fd0c0f403545',
            'd93eae966fac46dca927d6b114fa3f9e',
            '1bdec521316503d9d5ee65df3ea94ddf',
            'eef456431dea8b4acf83bdae3717f75f',
            '06f2519a2fafaa596bfef5cfa15c21b9',
            '251a7eac7e2fe809e4aa8d0d7012531a',
            '3bffc16e4c49b268a20f8d96a60b4058',
            'e886f9281999c5bb3b3e8862e2f7c988',
            '563bf90d61beef39f48dd625fcef1361',
            '4d37c850644563c69fd0acd9a049325b',
            'b87c921b91829ef3b13ca541ee1130a6',
            '2e65eb6b6ea383e109accce8326b0393',
            '9ca547f7439edc3e255c0f4d49aa8990',
            'a5e652614c9300f37816b1f9fd0c87f9',
            '14954f0b4697776f44494fe458d814ed',
            '7c8d9ab6c2761723fe42f8bb506cbcf7',
            'db7e1932679fdd99742aab04aa0d5a80',
            '4c6a1c83e568cd10f27c2d73ded19c28',
            '90ecbe6177e674c98de412413f7ac915',
            '90684a2ac55fe1ec2b8ebd5622520b73',
            '7472f9a7988607ca79707795991035e6',
            '56aff089878bf3352f8df172a3ae47d8',
            '65c0526cbe40161b8019a2a3171abd23',
            '377be0be33b4e3e310b4aabda173f84f',
            '9402e9aa6f69de6504da8d20c4fcaa2f',
            '123c1f4af313ad8c2ce648b2e71fb6e1',
            '1ffc626d30203dcdb0019fb80f726cf4',
            '76da1fbe3a50728c50fd2e621b5ad885',
            '082eb8be35f442fb52668e16a591d1d6',
            'e656f9ecf5fe27ec3e4a73d00c282fb3',
            '2ca8209d63274cd9a29bb74bcd77683a',
            '79bf5dce14bb7dd73a8e3611de7ce026',
            '3c849939a5d29399f344c4a0eca8a576',
            'ed3c0a94d59bece98835da7aa4f07ca2',
            '63919ed4ce10196438b6ad09d99cd795',
            '7678f3a833f19fea95f3c6029e2bc610',
            '3aa426831067d36b92be7c5f81c13c56',
            '9272e2d2cdd11050998c845077a30ea0',
            '088c4b53f5ec0ff814c19adae7f6246c',
            '4010a5e401fdf0a0354ddbcc0d012b17',
            'a87a385736c0a6189bd6589bd8445a93',
            '545f2b83d9616dccf60fa9830e9cd287',
            '4b706f7f92406352394037a6d4f4688d',
            'b7972b3941c44b90afa7b264bfba7387',
            '6f45732cf10881546f0fd23896d2bb60',
            '2e3579ca15af27f64b3c955a5bfc30ba',
            '34a2c5a91ae2aec99b7d1b5fa6780447',
            'a4d6616bd04f87335b0e53351227a9ee',
            '7f692b03945867d16179a8cefc83ea3f',
            '3bd141ee84a0e6414a26e7a4f281f8a2',
            'd1788f572d98b2b16ec5d5f3922b99bc',
            '0833ff6f61d98a57b288e8c3586b85a6',
            '8568261797de176bf0b43becc6285afb',
            'f9b0fda0c4a898f5b9e6f661c4ce4d07',
            '8ade895913685c67c5269f8aae42983e',
            '39bde67d5c8ed8a8b1c37eb8fa9f5ac0',
            '5c005e72c1418c44f569f2ea33ba54f3',
            '3f5b8cc9ea855a0afa7347d23e8d664e'],
 'varkey': ['0edd33d3c621e546455bd8ba1418bec8',
            '4bc3f883450c113c64ca42e1112a9e87',
            '72a1da770f5d7ac4c9ef94d822affd97',
            '970014d634e2b7650777e8e84d03ccd8',
            'f17e79aed0db7e279e955b5f493875a7',
            '9ed5a75136a940d0963da379db4af26a',
            'c4295f83465c7755e8fa364bac6a7ea5',
            'b1d758256b28fd850ad4944208cf1155',
            '42ffb34c743de4d88ca38011c990890b',
            '9958f0ecea8b2172c0c1995f9182c0f3',
            '956d7798fac20f82a8823f984d06f7f5',
            'a01bf44f2d16be928ca44aaf7b9b106b',
            'b5f1a33e50d40d103764c76bd4c6b6f8',
            '2637050c9fc0d4817e2d69de878aee8d',
            '113ecbe4a453269a0dd26069467fb5b5',
            '97d0754fe68f11b9e375d070a608c884',
            'c6a0b3e998d05068a5399778405200b4',
            'df556a33438db87bc41b1752c55e5e49',
            '90fb128d3a1af6e548521bb962bf1f05',
            '26298e9c1db517c215fadfb7d2a8d691',
            'a6cb761d61f8292d0df393a279ad0380',
            '12acd89b13cd5f8726e34d44fd486108',
            '95b1703fc57ba09fe0c3580febdd7ed4',
            'de11722d893e9f9121c381becc1da59a',
            '6d114ccb27bf391012e8974c546d9bf2',
            '5ce37e17eb4646ecfac29b9cc38d9340',
            '18c1b6e2157122056d0243d8a165cddb',
            '99693e6a59d1366c74d823562d7e1431',
            '6c7c64dc84a8bba758ed17eb025a57e3',
            'e17bc79f30eaab2fac2cbbe3458d687a',
            '1114bc2028009b923f0b01915ce5e7c4',
            '9c28524a16a1e1c1452971caa8d13476',
            'ed62e16363638360fdd6ad62112794f0',
            '5a8688f0b2a2c16224c161658ffd4044',
            '23f710842b9bb9c32f26648c786807ca',
            '44a98bf11e163f632c47ec6a49683a89',
            '0f18aff94274696d9b61848bd50ac5e5',
            '82408571c3e2424540207f833b6dda69',
            '303ff996947f0c7d1f43c8f3027b9b75',
            '7df4daf4ad29a3615a9b6ece5c99518a',
            'c72954a48d0774db0b4971c526260415',
            '1df9b76112dc6531e07d2cfda04411f0',
            '8e4d8e699119e1fc87545a647fb1d34f',
            'e6c4807ae11f36f091c57d9fb68548d1',
            '8ebf73aad49c82007f77a5c1ccec6ab4',
            '4fb288cc2040049001d2c7585ad123fc',
            '04497110efb9dceb13e2b13fb4465564',
            '75550e6cb5a88e49634c9ab69eda0430',
            'b6768473ce9843ea66a81405dd50b345',
            'cb2f430383f9084e03a653571e065de6',
            'ff4e66c07bae3e79fb7d210847a3b0ba',
            '7b90785125505fad59b13c186dd66ce3',
            '8b527a6aebdaec9eaef8eda2cb7783e5',
            '43fdaf53ebbc9880c228617d6a9b548b',
            '53786104b9744b98f052c46f1c850d0b',
            'b5ab3013dd1e61df06cbaf34ca2aee78',
            '7470469be9723030fdcc73a8cd4fbb10',
            'a35a63f5343ebe9ef8167bcb48ad122e',
            'fd8687f0757a210e9fdf181204c30863',
            '7a181e84bd5457d26a88fbae96018fb0',
            '653317b9362b6f9b9e1a580e68d494b5',
            '995c9dc0b689f03c45867b5faa5c18d1',
            '77a4d96d56dda398b9aabecfc75729fd',
            '84be19e053635f09f2665e7bae85b42d',
            '32cd652842926aea4aa6137bb2be2b5e',
            '493d4a4f38ebb337d10aa84e9171a554',
            'd9bff7ff454b0ec5a4a2a69566e2cb84',
            '3535d565ace3f31eb249ba2cc6765d7a',
            'f60e91fc3269eecf3231c6e9945697c6',
            'ab69cfadf51f8e604d9cc37182f6635a',
            '7866373f24a0b6ed56e0d96fcdafb877',
            '1ea448c2aac954f5d812e9d78494446a',
            'acc5599dd8ac02239a0fef4a36dd1668',
            'd8764468bb103828cf7e1473ce895073',
            '1b0d02893683b9f180458e4aa6b73982',
            '96d9b017d302df410a937dcdb8bb6e43',
            'ef1623cc44313cff440b1594a7e21cc6',
            '284ca2fa35807b8b0ae4d19e11d7dbd7',
            'f2e976875755f9401d54f36e2a23a594',
            'ec198a18e10e532403b7e20887c8dd80',
            '545d50ebd919e4a6949d96ad47e46a80',
            'dbdfb527060e0a71009c7bb0c68f1d44',
            '9cfa1322ea33da2173a024f2ff0d896d',
            '8785b1a75b0f3bd958dcd0e29318c521',
            '38f67b9e98e4a97b6df030a9fcdd0104',
            '192afffb2c880e82b05926d0fc6c448b',
            '6a7980ce7b105cf530952d74daaf798c',
            'ea3695e1351b9d6858bd958cf513ef6c',
            '6da0490ba0ba0343b935681d2cce5ba1',
            'f0ea23af08534011c60009ab29ada2f1',
            'ff13806cf19cc38721554d7c0fcdcd4b',
            '6838af1f4f69bae9d85dd188dcdf0688',
            '36cf44c92d550bfb1ed28ef583ddf5d7',
            'd06e3195b5376f109d5c4ec6c5d62ced',
            'c440de014d3d610707279b13242a5c36',
            'f0c5c6ffa5e0bd3a94c88f6b6f7c16b9',
            '3e40c3901cd7effc22bffc35dee0b4d9',
            'b63305c72bedfab97382c406d0c49bc6',
            '36bbaab22a6bd4925a99a2b408d2dbae',
            '307c5b8fcd0533ab98bc51e27a6ce461',
            '829c04ff4c07513c0b3ef05c03e337b5',
            'f17af0e895dda5eb98efc68066e84c54',
            '277167f3812afff1ffacb4a934379fc3',
            '2cb1dc3a9c72972e425ae2ef3eb597cd',
            '36aeaa3a213e968d4b5b679d3a2c97fe',
            '9241daca4fdd034a82372db50e1a0f3f',
            'c14574d9cd00cf2b5a7f77e53cd57885',
            '793de39236570aba83ab9b737cb521c9',
            '16591c0f27d60e29b85a96c33861a7ef',
            '44fb5c4d4f5cb79be5c174a3b1c97348',
            '674d2b61633d162be59dde04222f4740',
            'b4750ff263a65e1f9e924ccfd98f3e37',
            '62d0662d6eaeddedebae7f7ea3a4f6b6',
            '70c46bb30692be657f7eaa93ebad9897',
            '323994cfb9da285a5d9642e1759b224a',
            '1dbf57877b7b17385c85d0b54851e371',
            'dfa5c097cdc1532ac071d57b1d28d1bd',
            '3a0c53fa37311fc10bd2a9981f513174',
            'ba4f970c0a25c41814bdae2e506be3b4',
            '2dce3acb727cd13ccd76d425ea56e4f6',
            '5160474d504b9b3eefb68d35f245f4b3',
            '41a8a947766635dec37553d9a6c0cbb7',
            '25d6cfe6881f2bf497dd14cd4ddf445b',
            '41c78c135ed9e98c096640647265da1e',
            '5a4d404d8917e353e92a21072c3b2305',
            '02bc96846b3fdc71643f384cd3cc3eaf',
            '9ba4a9143f4e5d4048521c4f8877d88e',
            'a1f6258c877d5fcd8964484538bfc92c'],
 'D': {'walk1_pt': '20fbfebb6c4535fda454767108ddfb2ec068a4eced7d979e33ae7026116c6547',
       'walk0_pt': 'd4f82d0c92d79ac1c28282554b75c70631164b96c8240f1819ccfd790d94a37d',
       'walk1_key': '9ea9ccc092fc0ad24e911da8ed6ece11a17c7fb495a100f884068e2fd3e53795',
       'walk0_key': '2bfd74675cbaae5bd968d5d03ebf9a0f1c0626e801072c393a4a62965c2135b6',
       'bytefill': 'c21620e019b02e0d43c7ef86ec0d6978a833c761eac88a97b34ee936f37d6a8c',
       'random1000': '89d0584c4a184b46a0d96fa7cd5282defca9b762d3151ed00fb106c55ab11541',
       'chain1000': 'fe95d1ba6ca569ae31737a6459c4c97c',
       'chain1000_zero': 'adc883cf76c234032f31b33734aa4b51'},
 'sbox_sha256': 'c2d8e5eed6cbebd8625fc18f81486a7733c04f9b0129ffbe974c68b90308b4f2'}

FIPS_B_TRACE = [('input', '3243f6a8885a308d313198a2e0370734'),
 ('round[ 0].k_sch', '2b7e151628aed2a6abf7158809cf4f3c'),
 ('round[ 0].after_ark', '193de3bea0f4e22b9ac68d2ae9f84808'),
 ('round[ 1].start', '193de3bea0f4e22b9ac68d2ae9f84808'),
 ('round[ 1].after_sub', 'd42711aee0bf98f1b8b45de51e415230'),
 ('round[ 1].after_shift', 'd4bf5d30e0b452aeb84111f11e2798e5'),
 ('round[ 1].after_mix', '046681e5e0cb199a48f8d37a2806264c'),
 ('round[ 1].k_sch', 'a0fafe1788542cb123a339392a6c7605'),
 ('round[ 1].after_ark', 'a49c7ff2689f352b6b5bea43026a5049'),
 ('round[ 2].start', 'a49c7ff2689f352b6b5bea43026a5049'),
 ('round[ 2].after_sub', '49ded28945db96f17f39871a7702533b'),
 ('round[ 2].after_shift', '49db873b453953897f02d2f177de961a'),
 ('round[ 2].after_mix', '584dcaf11b4b5aacdbe7caa81b6bb0e5'),
 ('round[ 2].k_sch', 'f2c295f27a96b9435935807a7359f67f'),
 ('round[ 2].after_ark', 'aa8f5f0361dde3ef82d24ad26832469a'),
 ('round[ 3].start', 'aa8f5f0361dde3ef82d24ad26832469a'),
 ('round[ 3].after_sub', 'ac73cf7befc111df13b5d6b545235ab8'),
 ('round[ 3].after_shift', 'acc1d6b8efb55a7b1323cfdf457311b5'),
 ('round[ 3].after_mix', '75ec0993200b633353c0cf7cbb25d0dc'),
 ('round[ 3].k_sch', '3d80477d4716fe3e1e237e446d7a883b'),
 ('round[ 3].after_ark', '486c4eee671d9d0d4de3b138d65f58e7'),
 ('round[ 4].start', '486c4eee671d9d0d4de3b138d65f58e7'),
 ('round[ 4].after_sub', '52502f2885a45ed7e311c807f6cf6a94'),
 ('round[ 4].after_shift', '52a4c89485116a28e3cf2fd7f6505e07'),
 ('round[ 4].after_mix', '0fd6daa9603138bf6fc0106b5eb31301'),
 ('round[ 4].k_sch', 'ef44a541a8525b7fb671253bdb0bad00'),
 ('round[ 4].after_ark', 'e0927fe8c86363c0d9b1355085b8be01'),
 ('round[ 5].start', 'e0927fe8c86363c0d9b1355085b8be01'),
 ('round[ 5].after_sub', 'e14fd29be8fbfbba35c89653976cae7c'),
 ('round[ 5].after_shift', 'e1fb967ce8c8ae9b356cd2ba974ffb53'),
 ('round[ 5].after_mix', '25d1a9adbd11d168b63a338e4c4cc0b0'),
 ('round[ 5].k_sch', 'd4d1c6f87c839d87caf2b8bc11f915bc'),
 ('round[ 5].after_ark', 'f1006f55c1924cef7cc88b325db5d50c'),
 ('round[ 6].start', 'f1006f55c1924cef7cc88b325db5d50c'),
 ('round[ 6].after_sub', 'a163a8fc784f29df10e83d234cd503fe'),
 ('round[ 6].after_shift', 'a14f3dfe78e803fc10d5a8df4c632923'),
 ('round[ 6].after_mix', '4b868d6d2c4a8980339df4e837d218d8'),
 ('round[ 6].k_sch', '6d88a37a110b3efddbf98641ca0093fd'),
 ('round[ 6].after_ark', '260e2e173d41b77de86472a9fdd28b25'),
 ('round[ 7].start', '260e2e173d41b77de86472a9fdd28b25'),
 ('round[ 7].after_sub', 'f7ab31f02783a9ff9b4340d354b53d3f'),
 ('round[ 7].after_shift', 'f783403f27433df09bb531ff54aba9d3'),
 ('round[ 7].after_mix', '1415b5bf461615ec274656d7342ad843'),
 ('round[ 7].k_sch', '4e54f70e5f5fc9f384a64fb24ea6dc4f'),
 ('round[ 7].after_ark', '5a4142b11949dc1fa3e019657a8c040c'),
 ('round[ 8].start', '5a4142b11949dc1fa3e019657a8c040c'),
 ('round[ 8].after_sub', 'be832cc8d43b86c00ae1d44dda64f2fe'),
 ('round[ 8].after_shift', 'be3bd4fed4e1f2c80a642cc0da83864d'),
 ('round[ 8].after_mix', '00512fd1b1c889ff54766dcdfa1b99ea'),
 ('round[ 8].k_sch', 'ead27321b58dbad2312bf5607f8d292f'),
 ('round[ 8].after_ark', 'ea835cf00445332d655d98ad8596b0c5'),
 ('round[ 9].start', 'ea835cf00445332d655d98ad8596b0c5'),
 ('round[ 9].after_sub', '87ec4a8cf26ec3d84d4c46959790e7a6'),
 ('round[ 9].after_shift', '876e46a6f24ce78c4d904ad897ecc395'),
 ('round[ 9].after_mix', '473794ed40d4e4a5a3703aa64c9f42bc'),
 ('round[ 9].k_sch', 'ac7766f319fadc2128d12941575c006e'),
 ('round[ 9].after_ark', 'eb40f21e592e38848ba113e71bc342d2'),
 ('round[10].start', 'eb40f21e592e38848ba113e71bc342d2'),
 ('round[10].after_sub', 'e9098972cb31075f3d327d94af2e2cb5'),
 ('round[10].after_shift', 'e9317db5cb322c723d2e895faf090794'),
 ('round[10].k_sch', 'd014f9a8c9ee2589e13f0cc8b6630ca6'),
 ('round[10].after_ark', '3925841d02dc09fbdc118597196a0b32'),
 ('output', '3925841d02dc09fbdc118597196a0b32')]

FIPS_ROUND_KEYS = ['2b7e151628aed2a6abf7158809cf4f3c',
 'a0fafe1788542cb123a339392a6c7605',
 'f2c295f27a96b9435935807a7359f67f',
 '3d80477d4716fe3e1e237e446d7a883b',
 'ef44a541a8525b7fb671253bdb0bad00',
 'd4d1c6f87c839d87caf2b8bc11f915bc',
 '6d88a37a110b3efddbf98641ca0093fd',
 '4e54f70e5f5fc9f384a64fb24ea6dc4f',
 'ead27321b58dbad2312bf5607f8d292f',
 'ac7766f319fadc2128d12941575c006e',
 'd014f9a8c9ee2589e13f0cc8b6630ca6']

C1_ROUND_KEYS = ['000102030405060708090a0b0c0d0e0f',
 'd6aa74fdd2af72fadaa678f1d6ab76fe',
 'b692cf0b643dbdf1be9bc5006830b3fe',
 'b6ff744ed2c2c9bf6c590cbf0469bf41',
 '47f7f7bc95353e03f96c32bcfd058dfd',
 '3caaa3e8a99f9deb50f3af57adf622aa',
 '5e390f7df7a69296a7553dc10aa31f6b',
 '14f9701ae35fe28c440adf4d4ea9c026',
 '47438735a41c65b9e016baf4aebf7ad2',
 '549932d1f08557681093ed9cbe2c974e',
 '13111d7fe3944a17f307a78b4d2b30c5']


H = bytes.fromhex
ZERO = bytes(16)
ONES = bytes([0xFF]) * 16
FIPS_KEY = H(A.FIPS_KEY)
FIPS_PT = H(A.FIPS_PT)


def fill(b):
    return bytes([b]) * 16


# ===========================================================================
# Tiny test framework
# ===========================================================================
CASES = []        # (category, name, function)


def case(category, name):
    """Decorator: register fn as a test case. fn may return a detail string and
    signals failure by raising AssertionError (or any exception)."""
    def deco(fn):
        CASES.append((category, name, fn))
        return fn
    return deco


def vector(category, name, key_hex, pt_hex, ct_hex):
    """Register a known-answer test: encrypt(pt, key) must equal ct."""
    def fn():
        got = A.encrypt_block(H(pt_hex), H(key_hex)).hex()
        assert got == ct_hex, f"expected C={ct_hex} got C={got}"
        return f"K={key_hex} P={pt_hex} C={got}"
    CASES.append((category, name, fn))


def raises(exc, fn, *args, **kwargs):
    """Assert fn(...) raises exactly the given exception type."""
    try:
        fn(*args, **kwargs)
    except exc:
        return
    except Exception as e:                     # wrong exception type
        raise AssertionError(f"expected {exc.__name__}, got {type(e).__name__}: {e}")
    raise AssertionError(f"expected {exc.__name__}, but nothing was raised")


def flat(state):
    return A.state_to_bytes(state)


def digest_of(pairs):
    h = hashlib.sha256()
    for key, pt in pairs:
        h.update(A.encrypt_block(pt, key))
    return h.hexdigest()


def bit_msb(i):          # single 1 at position i (0 = MSB of byte 0)
    return (1 << (127 - i)).to_bytes(16, "big")


def bit_msb_inv(i):      # single 0 at position i, all others 1
    return (~(1 << (127 - i)) & ((1 << 128) - 1)).to_bytes(16, "big")


def prefix_ones(i):      # top i bits set (NIST VarTxt / VarKey pattern)
    return (((1 << i) - 1) << (128 - i)).to_bytes(16, "big")


def random_vectors(n):
    """Deterministic pseudo-random (key, plaintext) pairs from SHA-256(counter)."""
    for c in range(n):
        d = hashlib.sha256(b"aes128-golden-%d" % c).digest()
        yield d[:16], d[16:]


# ===========================================================================
# 1. FIPS 197
# ===========================================================================
CAT = "FIPS-197"
vector(CAT, "Appendix B (required vector)", A.FIPS_KEY, A.FIPS_PT, A.FIPS_CT)
vector(CAT, "Appendix C.1 (key=000102..0f)", A.C1_KEY, A.C1_PT, A.C1_CT)


@case(CAT, "Appendix B: selected intermediate states")
def _():
    _, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    m = dict(steps)
    for label, exp in A.FIPS_B_CHECKS.items():
        assert m[label] == exp, f"{label}: expected {exp} got {m[label]}"
    return f"{len(A.FIPS_B_CHECKS)} intermediate values match"


@case(CAT, "Appendix B: full 63-step trace (pinned)")
def _():
    _, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    assert len(steps) == len(FIPS_B_TRACE), f"{len(steps)} steps"
    for (lab, val), (elab, eval_) in zip(steps, FIPS_B_TRACE):
        assert lab == elab, f"label {lab!r} != {elab!r}"
        assert val == eval_, f"{lab}: expected {eval_} got {val}"
    return f"all {len(steps)} labelled states match"


@case(CAT, "built-in self_test() returns True")
def _():
    with contextlib.redirect_stdout(io.StringIO()):
        assert A.self_test() is True
    return "self_test() == True"


# ===========================================================================
# 2. Corner-case vectors
# ===========================================================================
CAT = "Corner vectors"
_corner_inputs = OrderedDict([
    ("key=0 pt=0",               (ZERO, ZERO)),
    ("key=0 pt=all-ones",        (ZERO, ONES)),
    ("key=all-ones pt=0",        (ONES, ZERO)),
    ("key=all-ones pt=all-ones", (ONES, ONES)),
    ("key=55.. pt=aa..",         (fill(0x55), fill(0xAA))),
    ("key=aa.. pt=55..",         (fill(0xAA), fill(0x55))),
    ("key=00..0f pt=0f..00",     (bytes(range(16)), bytes(range(15, -1, -1)))),
    ("pt = only LSB set",        (ZERO, bytes(15) + b"\x01")),
    ("key = only LSB set",       (bytes(15) + b"\x01", ZERO)),
    ("pt = only MSB set",        (ZERO, b"\x80" + bytes(15))),
    ("key = only MSB set",       (b"\x80" + bytes(15), ZERO)),
])
_corner_keymap = {"key=0 pt=0": "zero/zero", "key=0 pt=all-ones": "zero/ones",
                  "key=all-ones pt=0": "ones/zero", "key=all-ones pt=all-ones": "ones/ones",
                  "key=55.. pt=aa..": "55/aa", "key=aa.. pt=55..": "aa/55",
                  "key=00..0f pt=0f..00": "inc/dec", "pt = only LSB set": "lsb-pt",
                  "key = only LSB set": "lsb-key", "pt = only MSB set": "msb-pt",
                  "key = only MSB set": "msb-key"}
for _name, (_k, _p) in _corner_inputs.items():
    vector(CAT, _name, _k.hex(), _p.hex(), DATA["corner"][_corner_keymap[_name]])

# ===========================================================================
# 3. NIST AESAVS known-answer tests
# ===========================================================================
CAT = "AESAVS GFSbox"
for _i, (_p, _c) in enumerate(DATA["gfs"].items(), 1):
    vector(CAT, f"GFSbox #{_i}", ZERO.hex(), _p, _c)

CAT = "AESAVS KeySbox"
for _i, (_k, _c) in enumerate(DATA["ks"].items(), 1):
    vector(CAT, f"KeySbox #{_i}", _k, ZERO.hex(), _c)

CAT = "AESAVS VarTxt"
for _i in range(1, 129):
    vector(CAT, f"VarTxt COUNT={_i - 1} (top {_i} pt bits set)",
           ZERO.hex(), prefix_ones(_i).hex(), DATA["vartxt"][_i - 1])

CAT = "AESAVS VarKey"
for _i in range(1, 129):
    vector(CAT, f"VarKey COUNT={_i - 1} (top {_i} key bits set)",
           prefix_ones(_i).hex(), ZERO.hex(), DATA["varkey"][_i - 1])

# ===========================================================================
# 4. Bulk sweeps (compared by SHA-256 of the concatenated ciphertexts)
# ===========================================================================
CAT = "Bulk sweeps"


def sweep(name, pairs_fn, key):
    @case(CAT, name)
    def _():
        got = digest_of(pairs_fn())
        assert got == DATA["D"][key], f"sha256 expected {DATA['D'][key]} got {got}"
        return f"sha256(all ciphertexts)={got}"


sweep("walking-1 over plaintext (128 blocks, fixed key)",
      lambda: [(FIPS_KEY, bit_msb(i)) for i in range(128)], "walk1_pt")
sweep("walking-0 over plaintext (128 blocks, fixed key)",
      lambda: [(FIPS_KEY, bit_msb_inv(i)) for i in range(128)], "walk0_pt")
sweep("walking-1 over key (128 blocks, fixed plaintext)",
      lambda: [(bit_msb(i), FIPS_PT) for i in range(128)], "walk1_key")
sweep("walking-0 over key (128 blocks, fixed plaintext)",
      lambda: [(bit_msb_inv(i), FIPS_PT) for i in range(128)], "walk0_key")
sweep("all 256 byte-fills (key=bb.., pt=(255-b)..)",
      lambda: [(fill(b), fill(255 - b)) for b in range(256)], "bytefill")
sweep("1000 deterministic pseudo-random key/plaintext pairs",
      lambda: list(random_vectors(1000)), "random1000")


@case(CAT, "1000x chained encryption (pt <- ct), App B key")
def _():
    x = FIPS_PT
    for _ in range(1000):
        x = A.encrypt_block(x, FIPS_KEY)
    assert x.hex() == DATA["D"]["chain1000"], f"got {x.hex()}"
    return f"final C={x.hex()}"


@case(CAT, "1000x chained encryption (pt <- ct), zero key & zero start")
def _():
    x = ZERO
    for _ in range(1000):
        x = A.encrypt_block(x, ZERO)
    assert x.hex() == DATA["D"]["chain1000_zero"], f"got {x.hex()}"
    return f"final C={x.hex()}"


# ===========================================================================
# 5. GF(2^8)
# ===========================================================================
CAT = "GF(2^8)"


@case(CAT, "xtime chain from FIPS 197 Sec 4.2.1: 57->ae->47->8e->07")
def _():
    chain = [0x57, 0xAE, 0x47, 0x8E, 0x07]
    for a, b in zip(chain, chain[1:]):
        assert A.xtime(a) == b, f"xtime({a:02x}) = {A.xtime(a):02x}, expected {b:02x}"
    return "57 -> ae -> 47 -> 8e -> 07"


@case(CAT, "xtime(a) == gf_mul(a, 2) and stays 8-bit, all 256 values")
def _():
    for a in range(256):
        assert A.xtime(a) == A.gf_mul(a, 2)
        assert 0 <= A.xtime(a) <= 255
    return "256/256"


@case(CAT, "known products {57}*{83}={c1}, {57}*{13}={fe}")
def _():
    assert A.gf_mul(0x57, 0x83) == 0xC1
    assert A.gf_mul(0x57, 0x13) == 0xFE
    return "57*83=c1, 57*13=fe"


@case(CAT, "gf_mul(a,3) == xtime(a) ^ a, all 256 values")
def _():
    for a in range(256):
        assert A.gf_mul(a, 3) == A.xtime(a) ^ a
    return "256/256"


@case(CAT, "identity (a*1=a) and annihilator (a*0=0), all 256 values")
def _():
    for a in range(256):
        assert A.gf_mul(a, 1) == a and A.gf_mul(1, a) == a
        assert A.gf_mul(a, 0) == 0 and A.gf_mul(0, a) == 0
    return "256/256"


@case(CAT, "commutativity a*b == b*a, all 65536 pairs")
def _():
    for a in range(256):
        for b in range(a, 256):
            assert A.gf_mul(a, b) == A.gf_mul(b, a), f"{a:02x},{b:02x}"
    return "65536/65536"


@case(CAT, "distributivity a*(b^c) == a*b ^ a*c, sampled")
def _():
    for a in range(0, 256, 5):
        for b in range(0, 256, 7):
            for c in range(0, 256, 11):
                assert A.gf_mul(a, b ^ c) == A.gf_mul(a, b) ^ A.gf_mul(a, c)
    return "sampled grid ok"


@case(CAT, "associativity (a*b)*c == a*(b*c), sampled")
def _():
    for a in range(1, 256, 9):
        for b in range(1, 256, 13):
            for c in range(1, 256, 17):
                assert A.gf_mul(A.gf_mul(a, b), c) == A.gf_mul(a, A.gf_mul(b, c))
    return "sampled grid ok"


@case(CAT, "products stay within 8 bits, all 65536 pairs")
def _():
    for a in range(0, 256, 1):
        for b in range(0, 256, 1):
            assert 0 <= A.gf_mul(a, b) <= 255
    return "65536/65536"


@case(CAT, "inverse: a * inv(a) == 1 for every a in 1..255; inv(0) == 0")
def _():
    assert A.gf_inverse(0) == 0
    for a in range(1, 256):
        assert A.gf_mul(a, A.gf_inverse(a)) == 1, f"a={a:02x}"
    return "255/255 + inv(0)=0"


@case(CAT, "inverse of {53} is {ca} (FIPS 197 Sec 5.1.1)")
def _():
    assert A.gf_inverse(0x53) == 0xCA
    return "inv(53)=ca"


@case(CAT, "inverse is an involution: inv(inv(a)) == a, all 256")
def _():
    for a in range(256):
        assert A.gf_inverse(A.gf_inverse(a)) == a
    return "256/256"


# ===========================================================================
# 6. S-box
# ===========================================================================
CAT = "S-box"
SBOX_ROW0 = "637c777bf26b6fc53001672bfed7ab76"
SBOX_ROW15 = "8ca1890dbfe6426841992d0fb054bb16"


@case(CAT, "table has 256 entries, each a byte")
def _():
    assert len(A.SBOX) == 256 and all(0 <= v <= 255 for v in A.SBOX)
    return "256 byte entries"


@case(CAT, "bijection: all 256 outputs distinct")
def _():
    assert len(set(A.SBOX)) == 256
    return "256 distinct"


@case(CAT, "FIPS Figure 7 first row (0x00-0x0f)")
def _():
    assert bytes(A.SBOX[0:16]).hex() == SBOX_ROW0
    return SBOX_ROW0


@case(CAT, "FIPS Figure 7 last row (0xf0-0xff)")
def _():
    assert bytes(A.SBOX[240:256]).hex() == SBOX_ROW15
    return SBOX_ROW15


@case(CAT, "spot values S(00)=63 S(01)=7c S(53)=ed S(ff)=16 S(52)=00")
def _():
    assert (A.SBOX[0x00], A.SBOX[0x01], A.SBOX[0x53], A.SBOX[0xFF], A.SBOX[0x52]) == \
           (0x63, 0x7C, 0xED, 0x16, 0x00)
    return "ok"


@case(CAT, "no fixed points S(x)!=x and no opposite fixed points S(x)!=~x")
def _():
    for x in range(256):
        assert A.SBOX[x] != x and A.SBOX[x] != (x ^ 0xFF)
    return "256/256"


@case(CAT, "inverse S-box round-trips every byte")
def _():
    inv = [0] * 256
    for x, y in enumerate(A.SBOX):
        inv[y] = x
    for x in range(256):
        assert inv[A.SBOX[x]] == x and A.SBOX[inv[x]] == x
    return "256/256"


@case(CAT, "sbox_byte() agrees with SBOX table for all 256 inputs")
def _():
    for x in range(256):
        assert A.sbox_byte(x) == A.SBOX[x]
    return "256/256"


@case(CAT, "S-box checksum (SHA-256 of the 256-byte table)")
def _():
    got = hashlib.sha256(bytes(A.SBOX)).hexdigest()
    assert got == DATA["sbox_sha256"], f"got {got}"
    return got


# ===========================================================================
# 7. Key expansion
# ===========================================================================
CAT = "Key expansion"


@case(CAT, "returns 11 round keys, each a 4x4 grid of bytes")
def _():
    rks = A.key_expansion(FIPS_KEY)
    assert len(rks) == 11
    for rk in rks:
        assert len(rk) == 4 and all(len(row) == 4 for row in rk)
        assert all(0 <= v <= 255 for row in rk for v in row)
    return "11 x (4x4)"


@case(CAT, "round key 0 equals the cipher key (all key types)")
def _():
    for k in (FIPS_KEY, ZERO, ONES, bytes(range(16))):
        assert flat(A.key_expansion(k)[0]) == k
    return "4/4 keys"


@case(CAT, "FIPS A.1: RotWord(09cf4f3c)=cf4f3c09, SubWord=8a84eb01")
def _():
    w = [0x09, 0xCF, 0x4F, 0x3C]
    r = A.rot_word(w)
    assert bytes(r).hex() == "cf4f3c09"
    assert bytes(A.sub_word(r)).hex() == "8a84eb01"
    return "cf4f3c09 -> 8a84eb01"


@case(CAT, "RotWord / SubWord do not mutate their input")
def _():
    w = [1, 2, 3, 4]
    A.rot_word(w); A.sub_word(w)
    assert w == [1, 2, 3, 4]
    return "input unchanged"


@case(CAT, "Rcon[1..10] = 01 02 04 08 10 20 40 80 1b 36")
def _():
    assert bytes(A.RCON[1:11]).hex() == "01020408102040801b36"
    assert A.make_rcon(10)[1:] == A.RCON[1:]
    return "01020408102040801b36"


@case(CAT, "FIPS A.1: all 11 round keys for the Appendix B key")
def _():
    for r, (rk, exp) in enumerate(zip(A.key_expansion(FIPS_KEY), FIPS_ROUND_KEYS)):
        assert A.state_hex(rk) == exp, f"round key {r}: {A.state_hex(rk)} != {exp}"
    return "11/11 round keys"


@case(CAT, "FIPS App C.1 key: all 11 round keys")
def _():
    for r, (rk, exp) in enumerate(zip(A.key_expansion(H(A.C1_KEY)), C1_ROUND_KEYS)):
        assert A.state_hex(rk) == exp, f"round key {r}"
    return "11/11 round keys"


@case(CAT, "all-zero key: round 1 = 62636363 x4, last = b4ef5bcb...")
def _():
    rks = A.key_expansion(ZERO)
    assert A.state_hex(rks[1]) == "62636363" * 4
    assert A.state_hex(rks[2]) == "9b9898c9f9fbfbaa9b9898c9f9fbfbaa"
    assert A.state_hex(rks[10]) == "b4ef5bcb3e92e21123e951cf6f8f188e"
    return "rounds 1, 2, 10 match"


@case(CAT, "all-ones key: round 1 = e8e9e9e9 17161616 e8e9e9e9 17161616")
def _():
    rks = A.key_expansion(ONES)
    assert A.state_hex(rks[1]) == "e8e9e9e917161616e8e9e9e917161616"
    return "round 1 matches"


@case(CAT, "schedule recurrence: rk[r] col c == rk[r] col c-1 ^ rk[r-1] col c (c=1..3)")
def _():
    keys = [FIPS_KEY, ZERO, ONES] + [k for k, _ in random_vectors(20)]
    for key in keys:
        rks = A.key_expansion(key)
        for r in range(1, 11):
            for c in range(1, 4):
                for row in range(4):
                    assert rks[r][row][c] == rks[r][row][c - 1] ^ rks[r - 1][row][c]
    return f"{len(keys)} keys x 10 rounds x 3 cols"


@case(CAT, "different keys give different last round keys (20 random keys)")
def _():
    lasts = {A.state_hex(A.key_expansion(k)[10]) for k, _ in random_vectors(20)}
    assert len(lasts) == 20
    return "20 distinct"


@case(CAT, "key_expansion does not mutate its input and is repeatable")
def _():
    k = bytearray(FIPS_KEY)
    a = A.key_expansion(k)
    b = A.key_expansion(k)
    assert bytes(k) == FIPS_KEY and a == b
    return "unchanged, repeatable"


# ===========================================================================
# 8. Round functions
# ===========================================================================
CAT = "Round functions"
SEQ = A.bytes_to_state(bytes(range(16)))


@case(CAT, "SubBytes: all-zero state -> all 0x63")
def _():
    assert flat(A.sub_bytes(A.bytes_to_state(ZERO))) == fill(0x63)
    return "00.. -> 63.."


@case(CAT, "SubBytes: state 00..0f -> S-box row 0 (FIPS Figure 7)")
def _():
    assert flat(A.sub_bytes(SEQ)).hex() == SBOX_ROW0
    return SBOX_ROW0


@case(CAT, "SubBytes: FIPS App B round-1 state")
def _():
    st = A.bytes_to_state(H("193de3bea0f4e22b9ac68d2ae9f84808"))
    assert A.state_hex(A.sub_bytes(st)) == "d42711aee0bf98f1b8b45de51e415230"
    return "193de3.. -> d42711.."


@case(CAT, "SubBytes does not mutate its input")
def _():
    before = flat(SEQ)
    A.sub_bytes(SEQ)
    assert flat(SEQ) == before
    return "input unchanged"


@case(CAT, "ShiftRows: state 00..0f -> 00050a0f04090e03080d02070c01060b")
def _():
    assert A.state_hex(A.shift_rows(SEQ)) == "00050a0f04090e03080d02070c01060b"
    return "00050a0f04090e03080d02070c01060b"


@case(CAT, "ShiftRows: row 0 fixed; row r rotated left by r")
def _():
    out = A.shift_rows(SEQ)
    assert out[0] == SEQ[0]
    for r in range(1, 4):
        assert out[r] == SEQ[r][r:] + SEQ[r][:r], f"row {r}"
    return "rows 0..3 verified"


@case(CAT, "ShiftRows applied 4 times is the identity; uniform state unchanged")
def _():
    st = SEQ
    for _ in range(4):
        st = A.shift_rows(st)
    assert flat(st) == flat(SEQ)
    assert flat(A.shift_rows(A.bytes_to_state(fill(0xA5)))) == fill(0xA5)
    return "identity after 4 shifts"


@case(CAT, "ShiftRows: FIPS App B round-1 state")
def _():
    st = A.bytes_to_state(H("d42711aee0bf98f1b8b45de51e415230"))
    assert A.state_hex(A.shift_rows(st)) == "d4bf5d30e0b452aeb84111f11e2798e5"
    return "d42711.. -> d4bf5d.."


MIX_COLUMN_VECTORS = [
    ("db135345", "8e4da1bc"), ("f20a225c", "9fdc589d"), ("01010101", "01010101"),
    ("c6c6c6c6", "c6c6c6c6"), ("d4d4d4d5", "d5d5d7d6"), ("2d26314c", "4d7ebdf8"),
    ("00000000", "00000000"),
]
for _i, (_inp, _out) in enumerate(MIX_COLUMN_VECTORS, 1):
    @case(CAT, f"MixColumns single column {_inp} -> {_out}")
    def _(inp=_inp, out=_out):
        assert bytes(A.mix_single_column(list(H(inp)))).hex() == out
        return f"{inp} -> {out}"


@case(CAT, "MixColumns: FIPS App B round-1 state")
def _():
    st = A.bytes_to_state(H("d4bf5d30e0b452aeb84111f11e2798e5"))
    assert A.state_hex(A.mix_columns(st)) == "046681e5e0cb199a48f8d37a2806264c"
    return "d4bf5d.. -> 046681.."


@case(CAT, "MixColumns acts on each column independently")
def _():
    st = A.bytes_to_state(H("db135345f20a225cd4d4d4d5c6c6c6c6"))
    assert A.state_hex(A.mix_columns(st)) == "8e4da1bc9fdc589dd5d5d7d6c6c6c6c6"
    return "4 columns mixed independently"


@case(CAT, "MixColumns is linear: M(a ^ b) == M(a) ^ M(b) (50 random pairs)")
def _():
    vs = [d for d, _ in random_vectors(100)]
    for i in range(50):
        a, b = vs[2 * i], vs[2 * i + 1]
        ab = bytes(x ^ y for x, y in zip(a, b))
        lhs = flat(A.mix_columns(A.bytes_to_state(ab)))
        rhs = bytes(x ^ y for x, y in zip(flat(A.mix_columns(A.bytes_to_state(a))),
                                          flat(A.mix_columns(A.bytes_to_state(b)))))
        assert lhs == rhs
    return "50/50 pairs"


def _inv_mix_column(col):
    """Test-local InvMixColumns using the inverse matrix {0e 0b 0d 09} (FIPS Eq. 5.10)."""
    m = A.gf_mul
    a0, a1, a2, a3 = col
    return [m(a0, 14) ^ m(a1, 11) ^ m(a2, 13) ^ m(a3, 9),
            m(a0, 9) ^ m(a1, 14) ^ m(a2, 11) ^ m(a3, 13),
            m(a0, 13) ^ m(a1, 9) ^ m(a2, 14) ^ m(a3, 11),
            m(a0, 11) ^ m(a1, 13) ^ m(a2, 9) ^ m(a3, 14)]


@case(CAT, "MixColumns is invertible: InvMix(Mix(col)) == col (500 random columns)")
def _():
    n = 0
    for d, e in random_vectors(125):
        for chunk in (d[0:4], d[4:8], d[8:12], d[12:16]):
            col = list(chunk)
            assert _inv_mix_column(A.mix_single_column(col)) == col
            n += 1
    return f"{n}/{n} columns"


@case(CAT, "MixColumns is a bijection on all 2^16 columns of form (x,y,0,0)")
def _():
    seen = set()
    for x in range(256):
        for y in range(256):
            seen.add(tuple(A.mix_single_column([x, y, 0, 0])))
    assert len(seen) == 65536
    return "65536 distinct outputs"


@case(CAT, "AddRoundKey: XOR with zero key is the identity")
def _():
    assert flat(A.add_round_key(SEQ, A.bytes_to_state(ZERO))) == flat(SEQ)
    return "identity"


@case(CAT, "AddRoundKey: self-inverse and state ^ state == 0")
def _():
    k = A.bytes_to_state(FIPS_KEY)
    assert flat(A.add_round_key(A.add_round_key(SEQ, k), k)) == flat(SEQ)
    assert flat(A.add_round_key(SEQ, SEQ)) == ZERO
    return "involution, x^x=0"


@case(CAT, "AddRoundKey: FIPS App B round 0")
def _():
    st = A.add_round_key(A.bytes_to_state(FIPS_PT), A.bytes_to_state(FIPS_KEY))
    assert A.state_hex(st) == "193de3bea0f4e22b9ac68d2ae9f84808"
    return "193de3bea0f4e22b9ac68d2ae9f84808"


@case(CAT, "AddRoundKey does not mutate its inputs")
def _():
    s, k = A.bytes_to_state(FIPS_PT), A.bytes_to_state(FIPS_KEY)
    s0, k0 = flat(s), flat(k)
    A.add_round_key(s, k)
    assert flat(s) == s0 and flat(k) == k0
    return "inputs unchanged"


# ===========================================================================
# 9. State conversion
# ===========================================================================
CAT = "State conversion"


@case(CAT, "column-major layout: state[row][col] = in[row + 4*col]")
def _():
    st = A.bytes_to_state(bytes(range(16)))
    for r in range(4):
        for c in range(4):
            assert st[r][c] == r + 4 * c
    assert st[1][0] == 1 and st[0][1] == 4 and st[3][3] == 15
    return "all 16 positions"


@case(CAT, "bytes -> state -> bytes round-trip (100 random blocks + corners)")
def _():
    blocks = [d for d, _ in random_vectors(50)] + [e for _, e in random_vectors(50)]
    blocks += [ZERO, ONES, bytes(range(16))]
    for b in blocks:
        assert A.state_to_bytes(A.bytes_to_state(b)) == b
    return f"{len(blocks)} blocks"


@case(CAT, "state_hex matches bytes.hex() of the flat block")
def _():
    assert A.state_hex(A.bytes_to_state(FIPS_PT)) == FIPS_PT.hex()
    return FIPS_PT.hex()


# ===========================================================================
# 10. Input validation
# ===========================================================================
CAT = "Input validation"
for _n in (0, 1, 15, 17, 32, 64):
    @case(CAT, f"{_n}-byte key rejected (ValueError)")
    def _(n=_n):
        raises(ValueError, A.encrypt_block, FIPS_PT, bytes(n))
        raises(ValueError, A.key_expansion, bytes(n))
        return "ValueError"

for _n in (0, 1, 15, 17, 32):
    @case(CAT, f"{_n}-byte plaintext rejected (ValueError)")
    def _(n=_n):
        raises(ValueError, A.encrypt_block, bytes(n), FIPS_KEY)
        return "ValueError"

for _label, _bad in (("str", "2b7e151628aed2a6"), ("hex str (32 chars)", A.FIPS_KEY),
                     ("int", 12345), ("list of ints", list(range(16))), ("None", None)):
    @case(CAT, f"key of type {_label} rejected (TypeError)")
    def _(bad=_bad):
        raises(TypeError, A.encrypt_block, FIPS_PT, bad)
        return "TypeError"

    @case(CAT, f"plaintext of type {_label} rejected (TypeError)")
    def _(bad=_bad):
        raises(TypeError, A.encrypt_block, bad, FIPS_KEY)
        return "TypeError"


@case(CAT, "bytearray and memoryview inputs accepted, same result as bytes")
def _():
    exp = H(A.FIPS_CT)
    assert A.encrypt_block(bytearray(FIPS_PT), bytearray(FIPS_KEY)) == exp
    assert A.encrypt_block(memoryview(FIPS_PT), memoryview(FIPS_KEY)) == exp
    return "bytes == bytearray == memoryview"


@case(CAT, "inputs are not mutated by encryption")
def _():
    pt, key = bytearray(FIPS_PT), bytearray(FIPS_KEY)
    A.encrypt_block(pt, key)
    A.encrypt_block(pt, key, trace=False)
    assert bytes(pt) == FIPS_PT and bytes(key) == FIPS_KEY
    return "plaintext and key unchanged"


@case(CAT, "returns exactly 16 bytes of type bytes")
def _():
    ct = A.encrypt_block(FIPS_PT, FIPS_KEY)
    assert isinstance(ct, bytes) and len(ct) == 16
    return "bytes, len 16"


@case(CAT, "bad-input failures happen before any output is printed")
def _():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        raises(ValueError, A.encrypt_block, bytes(3), FIPS_KEY, True)
    assert buf.getvalue() == ""
    return "no partial trace output"


# ===========================================================================
# 11. Cipher properties
# ===========================================================================
CAT = "Properties"


def popcount(b):
    return bin(int.from_bytes(b, "big")).count("1")


@case(CAT, "deterministic: same inputs give the same ciphertext (50 runs)")
def _():
    first = A.encrypt_block(FIPS_PT, FIPS_KEY)
    for _ in range(50):
        assert A.encrypt_block(FIPS_PT, FIPS_KEY) == first
    return first.hex()


@case(CAT, "ciphertext never equals plaintext on all test vectors")
def _():
    for k, p in list(random_vectors(200)) + [(ZERO, ZERO), (ONES, ONES)]:
        assert A.encrypt_block(p, k) != p
    return "202 vectors"


@case(CAT, "plaintext avalanche: flip each of 128 pt bits, 30..98 output bits change, mean ~64")
def _():
    base = A.encrypt_block(FIPS_PT, FIPS_KEY)
    diffs = []
    for i in range(128):
        flipped = bytes(x ^ y for x, y in zip(FIPS_PT, bit_msb(i)))
        diffs.append(popcount(bytes(x ^ y for x, y in
                                    zip(base, A.encrypt_block(flipped, FIPS_KEY)))))
    assert min(diffs) >= 30 and max(diffs) <= 98, f"min={min(diffs)} max={max(diffs)}"
    mean = sum(diffs) / len(diffs)
    assert 56 <= mean <= 72, f"mean={mean}"
    return f"min={min(diffs)} max={max(diffs)} mean={mean:.1f} bits"


@case(CAT, "key avalanche: flip each of 128 key bits, 30..98 output bits change, mean ~64")
def _():
    base = A.encrypt_block(FIPS_PT, FIPS_KEY)
    diffs = []
    for i in range(128):
        flipped = bytes(x ^ y for x, y in zip(FIPS_KEY, bit_msb(i)))
        diffs.append(popcount(bytes(x ^ y for x, y in
                                    zip(base, A.encrypt_block(FIPS_PT, flipped)))))
    assert min(diffs) >= 30 and max(diffs) <= 98, f"min={min(diffs)} max={max(diffs)}"
    mean = sum(diffs) / len(diffs)
    assert 56 <= mean <= 72, f"mean={mean}"
    return f"min={min(diffs)} max={max(diffs)} mean={mean:.1f} bits"


@case(CAT, "every single-bit plaintext flip gives a distinct ciphertext (128 distinct)")
def _():
    cts = {A.encrypt_block(bit_msb(i), FIPS_KEY) for i in range(128)}
    assert len(cts) == 128
    return "128 distinct"


@case(CAT, "every single-bit key flip gives a distinct ciphertext (128 distinct)")
def _():
    cts = {A.encrypt_block(FIPS_PT, bit_msb(i)) for i in range(128)}
    assert len(cts) == 128
    return "128 distinct"


@case(CAT, "256 byte-fill plaintexts under one key -> 256 distinct ciphertexts (injective)")
def _():
    cts = {A.encrypt_block(fill(b), FIPS_KEY) for b in range(256)}
    assert len(cts) == 256
    return "256 distinct"


@case(CAT, "blocks are independent: result does not depend on earlier calls (ECB)")
def _():
    a = A.encrypt_block(FIPS_PT, FIPS_KEY)
    A.encrypt_block(ONES, ONES)
    A.encrypt_block(ZERO, ZERO)
    assert A.encrypt_block(FIPS_PT, FIPS_KEY) == a
    return "no hidden state between calls"


@case(CAT, "trace=True and trace=False give identical ciphertext")
def _():
    with contextlib.redirect_stdout(io.StringIO()):
        t = A.encrypt_block(FIPS_PT, FIPS_KEY, trace=True)
    assert t == A.encrypt_block(FIPS_PT, FIPS_KEY, trace=False)
    return t.hex()


# ===========================================================================
# 12. Trace
# ===========================================================================
CAT = "Trace"


@case(CAT, "encrypt_block_with_trace returns 63 steps and the right ciphertext")
def _():
    ct, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    assert ct.hex() == A.FIPS_CT and len(steps) == 63, f"{len(steps)} steps"
    return "63 steps"


@case(CAT, "first step is input, last step is output")
def _():
    _, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    assert steps[0] == ("input", A.FIPS_PT) and steps[-1] == ("output", A.FIPS_CT)
    return "input ... output"


@case(CAT, "round 0 has only key-schedule and AddRoundKey steps")
def _():
    _, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    r0 = [l for l, _ in steps if l.startswith("round[ 0]")]
    assert r0 == ["round[ 0].k_sch", "round[ 0].after_ark"], r0
    return str(r0)


@case(CAT, "rounds 1-9 each have start/sub/shift/mix/k_sch/ark (6 steps)")
def _():
    _, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    for r in range(1, 10):
        labels = [l for l, _ in steps if l.startswith(f"round[{r:2d}]")]
        assert [l.split(".")[1] for l in labels] == \
               ["start", "after_sub", "after_shift", "after_mix", "k_sch", "after_ark"], r
    return "9 rounds x 6 steps"


@case(CAT, "round 10 has NO MixColumns step (5 steps)")
def _():
    _, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    labels = [l for l, _ in steps if l.startswith("round[10]")]
    assert [l.split(".")[1] for l in labels] == \
           ["start", "after_sub", "after_shift", "k_sch", "after_ark"], labels
    assert "round[10].after_mix" not in [l for l, _ in steps]
    return "no after_mix in round 10"


@case(CAT, "each step's value is a 32-char lowercase hex string")
def _():
    _, steps = A.encrypt_block_with_trace(ZERO, ZERO)
    for l, v in steps:
        assert len(v) == 32 and v == v.lower() and bytes.fromhex(v), l
    return "63/63 well-formed"


@case(CAT, "trace chains correctly: after_ark(r) == start(r+1); ARK = prev ^ k_sch")
def _():
    _, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    m = dict(steps)
    for r in range(1, 10):
        assert m[f"round[{r:2d}].after_ark"] == m[f"round[{r + 1:2d}].start"]
    for r in range(1, 11):
        pre = m[f"round[{r:2d}].after_mix"] if r < 10 else m["round[10].after_shift"]
        x = bytes(a ^ b for a, b in zip(H(pre), H(m[f"round[{r:2d}].k_sch"])))
        assert x.hex() == m[f"round[{r:2d}].after_ark"], r
    return "round-to-round chaining verified"


@case(CAT, "trace=False prints nothing")
def _():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        A.encrypt_block(FIPS_PT, FIPS_KEY)
        A.encrypt_block(FIPS_PT, FIPS_KEY, trace=False)
        A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    assert buf.getvalue() == "", repr(buf.getvalue()[:60])
    return "stdout empty"


@case(CAT, "trace=True prints exactly the 63 returned steps, in order")
def _():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        A.encrypt_block(FIPS_PT, FIPS_KEY, trace=True)
    lines = buf.getvalue().splitlines()
    _, steps = A.encrypt_block_with_trace(FIPS_PT, FIPS_KEY)
    assert len(lines) == 63
    for line, (l, v) in zip(lines, steps):
        printed_label, printed_value = line.rsplit(None, 1)   # labels can contain a space
        assert printed_label.strip() == l and printed_value == v, line
    return "63 printed lines match"


@case(CAT, "trace of all-zero input: round 0 after_ark == key")
def _():
    _, steps = A.encrypt_block_with_trace(ZERO, FIPS_KEY)
    assert dict(steps)["round[ 0].after_ark"] == A.FIPS_KEY
    return "0 ^ key = key"


# ===========================================================================
# 13. Command-line interface
# ===========================================================================
CAT = "CLI"


def run_cli(*args):
    return subprocess.run([sys.executable, MODEL_PATH, *args], capture_output=True,
                          text=True, timeout=60)


@case(CAT, "no args: runs FIPS self-test, exit 0, prints OVERALL: PASS")
def _():
    r = run_cli()
    assert r.returncode == 0 and "OVERALL: PASS" in r.stdout
    return "exit 0"


@case(CAT, "-k/-p: prints key, plaintext, round keys and ciphertext")
def _():
    r = run_cli("-k", A.FIPS_KEY, "-p", A.FIPS_PT)
    assert r.returncode == 0
    for needle in (A.FIPS_KEY, A.FIPS_PT, A.FIPS_CT, "Round key 10"):
        assert needle in r.stdout, needle
    return f"ciphertext {A.FIPS_CT} printed"


@case(CAT, "uppercase hex accepted")
def _():
    r = run_cli("-k", A.FIPS_KEY.upper(), "-p", A.FIPS_PT.upper())
    assert r.returncode == 0 and A.FIPS_CT in r.stdout
    return "uppercase ok"


@case(CAT, "0x-prefixed hex accepted")
def _():
    r = run_cli("-k", "0x" + A.FIPS_KEY, "-p", "0X" + A.FIPS_PT)
    assert r.returncode == 0 and A.FIPS_CT in r.stdout
    return "0x prefix ok"


@case(CAT, "--trace with -k/-p prints the 63-step trace")
def _():
    r = run_cli("-k", A.FIPS_KEY, "-p", A.FIPS_PT, "--trace")
    assert r.returncode == 0
    assert "round[10].after_ark" in r.stdout and "round[ 1].after_mix" in r.stdout
    assert r.stdout.count("round[") == 61      # 2 (round 0) + 9*6 + 5 (round 10)
    assert "input " in r.stdout and "output " in r.stdout
    return "trace present (63 steps incl. input/output)"


@case(CAT, "all-zero key/plaintext via CLI matches 66e94bd4ef8a2c3b884cfa59ca342b2e")
def _():
    r = run_cli("-k", "00" * 16, "-p", "00" * 16)
    assert "66e94bd4ef8a2c3b884cfa59ca342b2e" in r.stdout
    return "66e94bd4ef8a2c3b884cfa59ca342b2e"


for _label, _args in (("key too short", ["-k", "00", "-p", "00" * 16]),
                      ("key too long", ["-k", "00" * 17, "-p", "00" * 16]),
                      ("plaintext too short", ["-k", "00" * 16, "-p", "abcd"]),
                      ("non-hex key", ["-k", "zz" * 16, "-p", "00" * 16]),
                      ("non-hex plaintext", ["-k", "00" * 16, "-p", "gg" * 16]),
                      ("key without plaintext", ["-k", "00" * 16]),
                      ("plaintext without key", ["-p", "00" * 16]),
                      ("empty key", ["-k", "", "-p", "00" * 16])):
    @case(CAT, f"{_label}: clean error, exit code 2, no traceback")
    def _(args=_args):
        r = run_cli(*args)
        assert r.returncode == 2, f"exit {r.returncode}"
        assert "Traceback" not in r.stderr and "error" in r.stderr.lower()
        return "exit 2"


# ===========================================================================
# Runner
# ===========================================================================
def main():
    ap = argparse.ArgumentParser(description="Exhaustive AES-128 model tests")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="print only failures and the summary")
    args = ap.parse_args()

    stats = OrderedDict()           # category -> [passed, total]
    failures = []

    print("=" * 100)
    print(f"AES-128 golden model - exhaustive test suite ({len(CASES)} cases)")
    print("=" * 100)
    last_cat = None
    for category, name, fn in CASES:
        if category != last_cat:
            if not args.quiet:
                print(f"\n--- {category} " + "-" * max(0, 90 - len(category)))
            last_cat = category
        try:
            detail = fn() or ""
            ok = True
        except Exception as e:      # AssertionError or anything unexpected
            detail = f"{type(e).__name__}: {e}"
            ok = False
        stats.setdefault(category, [0, 0])
        stats[category][1] += 1
        stats[category][0] += ok
        if not ok:
            failures.append((category, name, detail))
        if not args.quiet or not ok:
            print(f"[{'PASS' if ok else 'FAIL'}] {name} | {detail}")

    total = sum(t for _, t in stats.values())
    passed = sum(p for p, _ in stats.values())
    print("\n" + "=" * 100)
    print(f"{'Category':<22s}{'Passed':>8s}{'Total':>8s}   Status")
    print("-" * 100)
    for cat, (p, t) in stats.items():
        print(f"{cat:<22s}{p:>8d}{t:>8d}   {'PASS' if p == t else 'FAIL'}")
    print("-" * 100)
    print(f"{'TOTAL':<22s}{passed:>8d}{total:>8d}")
    print("=" * 100)
    if failures:
        print(f"OVERALL: FAIL - {len(failures)} of {total} cases failed")
        for cat, name, detail in failures:
            print(f"  [{cat}] {name}: {detail}")
    else:
        print(f"OVERALL: PASS - all {total} cases passed (ideal, corner and error cases)")
    print("=" * 100)
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()
