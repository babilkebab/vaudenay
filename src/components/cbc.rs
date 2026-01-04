
use aes::Aes128;
use aes::cipher::{
    BlockEncrypt, BlockDecrypt,
    generic_array::GenericArray,
};
use crate::IV;


fn xor_block(b1: &[u8], b2: &[u8]) -> [u8; 16]{
    let mut xored = [0u8; 16];
    for i in 0..16{
        xored[i] = b1[i] ^ b2[i];
    }
    xored
}

pub(crate) fn cbc_enc(plaintext: &[u8], cipher: Aes128) -> Vec<u8>{
    let blocks = plaintext.len() / 16;
    let mut ciphertext = Vec::with_capacity(blocks*16);
    let mut prev_block = IV.clone();
    for b_index in 0..blocks{
        let (slice1, slice2) = (b_index*16, (b_index*16)+16);
        let plain_block = &plaintext[slice1..slice2];
        let xored_block = xor_block(plain_block, &prev_block);
        let mut cipher_block = GenericArray::from(xored_block);
        cipher.encrypt_block(&mut cipher_block); 
        let slice_cipher_block = cipher_block.as_slice();
        slice_cipher_block.into_iter().for_each(|item| ciphertext.push(*item));
        prev_block.copy_from_slice(slice_cipher_block);
    }


    ciphertext

}

pub(crate) fn cbc_dec(ciphertext: &[u8], cipher: Aes128) -> Vec<u8>{
    let blocks = ciphertext.len() / 16;
    let mut plaintext = Vec::with_capacity(blocks*16);
    let mut prev_block = IV.clone();
    for b_index in 0..blocks{
        let mut cipher_block =  [0u8; 16];
        let (slice1, slice2) = (b_index*16, (b_index*16)+16);
        cipher_block.clone_from_slice(&ciphertext[slice1..slice2]);
        let mut dec_block = GenericArray::from(cipher_block);
        cipher.decrypt_block(&mut dec_block); 
        let slice_dec_block = dec_block.as_slice();
        let plain_block = xor_block(slice_dec_block, &prev_block);
        plain_block.into_iter().for_each(|item| plaintext.push(item));
        prev_block.copy_from_slice(&cipher_block);
    }


    plaintext

}
