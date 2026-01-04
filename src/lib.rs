

pub mod components;


static KEY: [u8; 16] = [
    0x5b, 0xfc, 0xe7, 0x5e, 0x57, 0xc5, 0x4d, 0xda, 0x2d, 0xd4, 0x7e, 0x07, 0x0a, 0xef,
    0x43, 0x29,
];

pub static IV: [u8; 16] = [
    0x3a, 0x1f, 0x09, 0x13, 0xf3, 0x95, 0xfa, 0x2d, 0x77, 0xdc, 0xac, 0x1e, 0x4f, 0x53, 0x21, 0x99
];








pub mod utils{

    use aes::Aes128;
    use aes::cipher::{KeyInit,
        generic_array::GenericArray,
    };
    use crate::KEY;
    use super::components::cbc::{cbc_enc, cbc_dec};
    use super::components::pkcs7::*;



    pub fn encrypt(plaintext: &[u8]) -> Vec<u8>{
        let cipher = Aes128::new(&GenericArray::from(KEY));
        let padded_plain = pkcs7(plaintext);
        
        cbc_enc(&padded_plain, cipher)
    }
    
    
    
    pub(crate) fn decrypt(ciphertext: &Vec<u8>) -> Vec<u8>{
        let cipher = Aes128::new(&GenericArray::from(KEY));
        
        cbc_dec(&ciphertext, cipher)
    }
    
    
    
    
    pub fn oracle(ciphertext: &Vec<u8>) -> bool{
        let plain = decrypt(ciphertext);
        ver_pkcs7(&plain)
    }
    
    
    
    
    pub fn search_padding(ciphertext: &mut Vec<u8>, byte: usize) -> (){
        loop {
            ciphertext[byte] = inc_w_overflow(ciphertext[byte]);
            match oracle(&ciphertext){
                true => break,
                false => ()
            };
        }
    }
    
    
    pub fn inc_w_overflow(x: u8) -> u8{
        if x == 255{
            return 0;
        }
        else{
            return x + 1;
        }
    }
    
    pub fn dec_w_overflow(x: u8) -> u8{
        if x == 0{
            return 255;
        }
        else{
            return x - 1;
        }
    }
    
}







#[cfg(test)]
#[path = "tests.rs"]
mod tests;