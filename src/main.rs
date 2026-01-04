
use vaudenay::utils::{encrypt, search_padding, inc_w_overflow, dec_w_overflow, oracle};
use vaudenay::components::pkcs7::unpad;
use std::fs::File;
use std::io::prelude::*;



fn main() {

    let files = std::fs::read_dir("./texts").unwrap();

    for entry in files{
        let path = entry.as_ref().unwrap().path();
        let filename = entry.as_ref().unwrap().file_name();
        let mut file = File::open(path).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();

        println!("Exploiting {filename:?}");
        print!("\n\n");


        let bytes = text.as_bytes();
        let entire_ciphertext = encrypt(bytes);
        let mut ciphertext = entire_ciphertext.clone();
        let start_i = entire_ciphertext.iter().count() - 16;
        let mut recovered_plaintext: Vec<u8> = Vec::with_capacity(start_i);
        let mut intermediate: Vec<u8> = Vec::with_capacity(16);
    
    
        //I should start from second-last 16-byte block
        let mut byte_cnt = 1;
        let mut block_n = start_i+16;
        for byte in (1..start_i).rev(){
    
            // new block
            if byte_cnt > 16{
                byte_cnt = 1;
                block_n -= 16;
                ciphertext = entire_ciphertext[..block_n].to_vec();
                intermediate = Vec::with_capacity(16);
            }
    
            search_padding(&mut ciphertext, byte);
    
            //pkcs7 padding verifying
            ciphertext[byte-1] = inc_w_overflow(ciphertext[byte-1]);
            if !oracle(&ciphertext) {
                ciphertext[byte-1] = dec_w_overflow(ciphertext[byte-1]);
                search_padding(&mut ciphertext, byte);
            }
            else{
                ciphertext[byte-1] = dec_w_overflow(ciphertext[byte-1]); 
            }
            
            // intermediate deciphered byte
            let intermediate_byte = ciphertext[byte] ^ byte_cnt;
            intermediate.push(intermediate_byte);
    
            //real plaintext byte
            let plain_byte = intermediate_byte ^ entire_ciphertext[byte];
            recovered_plaintext.push(plain_byte);
    
            // next byte (if same block, set ciphertext to desired pkcs7 padding)
            byte_cnt += 1;
            if byte_cnt <= 16{
                for (i, int_byte) in intermediate.iter().enumerate(){
                    ciphertext[block_n-17-i] = int_byte ^ (byte_cnt);
                }
            }
        }
    
        recovered_plaintext.reverse();
        let unpadded_recovered_plaintext = unpad(&recovered_plaintext);
        let str_recovered_plaintext = String::from_utf8(unpadded_recovered_plaintext).unwrap();
        println!("{str_recovered_plaintext}");
        print!("\n\n");
        println!("-------------------------------------------");
        print!("\n\n");



    } 

}
